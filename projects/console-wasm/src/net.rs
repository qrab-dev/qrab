//! Every management read and action, through the BMC's Redfish bridge.
//!
//! Redfish advertises native `/redfish` URIs, and the page follows the URLs
//! the service gives it rather than building its own. A browser cannot call
//! those directly — it has a cookie and a CSRF token, not a bearer — so each
//! one is rewritten onto the BMC's `/bmc/redfish` bridge, which is also where
//! the only check that a URL is ours happens.

use serde_json::Value;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{Headers, RequestInit, Response};

use crate::dom::win;
use crate::state;

/// The BMC's own endpoints, beside the bridge.
pub const SESSION: &str = "/api/session";
pub const LOGOUT: &str = "/auth/logout";

/// Where a management URL is reached through the browser's bridge, refusing
/// anything that is not plainly a path in this origin's Redfish tree.
///
/// A VM chooses these URLs. They go to a URL parser next, so whatever one
/// would rewrite (dot segments, escapes, a backslash, a tab) is refused here,
/// and what is left cannot traverse out of the bridge.
pub fn bridge(path: &str) -> Result<String, String> {
    let resource = path.split('?').next().unwrap_or_default();
    let ours = resource == "/redfish" || resource.starts_with("/redfish/");
    let plain = path
        .chars()
        .all(|c| c.is_ascii_graphic() && !"%#\\".contains(c))
        && !resource.split('/').any(|part| part == "." || part == "..");
    if ours && plain {
        Ok(format!("/bmc{path}"))
    } else {
        Err("Invalid management URL".to_owned())
    }
}

/// Words from a VM or a service, shown as theirs rather than as the BMC's
/// own: one line, bounded, and quoted.
///
/// The page's own sentences stay unquoted, so an operator can always tell
/// which of the two is speaking.
pub fn quote(text: &str) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let bounded: String = line.chars().take(300).collect();
    format!("\u{201c}{bounded}\u{201d}")
}

/// What a failed response is telling the operator.
///
/// A service's own words are quoted; a proxy's HTML error page is not words
/// at all, so the page says what happened in its own voice instead.
fn failure(status: u16, text: &str) -> String {
    let body: Value = serde_json::from_str(text).unwrap_or_default();
    let error = &body["error"];
    let words = error["@Message.ExtendedInfo"][0]["Message"]
        .as_str()
        .or(error["message"].as_str())
        .unwrap_or(text)
        .trim();
    if words.starts_with('<') {
        format!("VM access is unavailable ({status}). Check the VM's status or try again shortly.")
    } else if words.is_empty() {
        format!("Request failed ({status}).")
    } else {
        quote(words)
    }
}

/// Fetch a URL of this origin, answering with its status and body. With a
/// body of its own, the request is a POST.
pub async fn fetch(url: &str, post: Option<&Value>, csrf: &str) -> Result<(u16, String), JsValue> {
    let init = RequestInit::new();
    if let Some(body) = post {
        let headers = Headers::new()?;
        headers.set("Content-Type", "application/json")?;
        headers.set("X-CSRF-Token", csrf)?;
        init.set_method("POST");
        init.set_headers(&headers);
        init.set_body(&body.to_string().into());
    }
    let response: Response = JsFuture::from(win().fetch_with_str_and_init(url, &init))
        .await?
        .unchecked_into();
    let text = JsFuture::from(response.text()?).await?;
    Ok((response.status(), text.as_string().unwrap_or_default()))
}

/// Send a request to the BMC and read its JSON answer, null if it has none.
///
/// The session is checked before the request and again after it: a reply that
/// arrives after the operator signed out must not reach the page.
async fn request(url: &str, post: Option<Value>) -> Result<Value, String> {
    let over = || url != SESSION && !state::signed_in();
    let ended = || Err("Your session ended. Sign in to reconnect.".to_owned());
    if over() {
        return ended();
    }
    let csrf = state::with(|state| state.session["user"]["csrf"].clone());
    let answer = fetch(url, post.as_ref(), csrf.as_str().unwrap_or_default()).await;
    let (status, text) = answer.map_err(|_| match post {
        Some(_) => {
            "Connection lost. The action may have reached the VM; check its status before retrying."
        }
        None => "Unable to reach the VM. Check your connection or try again shortly.",
    })?;
    if status == 401 {
        crate::bmc::signed_out();
    }
    if status == 401 || over() {
        return ended();
    }
    match status {
        204 => Ok(Value::Null),
        200..300 => serde_json::from_str(&text)
            .map_err(|_| "The VM's answer was not valid JSON.".to_owned()),
        _ => Err(failure(status, &text)),
    }
}

/// Read who is signed in.
pub async fn session() -> Result<Value, String> {
    request(SESSION, None).await
}

/// End the session.
pub async fn logout() -> Result<Value, String> {
    request(LOGOUT, Some(Value::Null)).await
}

/// Read a Redfish resource.
pub async fn get(path: &str) -> Result<Value, String> {
    request(&bridge(path)?, None).await
}

/// Post to a Redfish action's target, which the system itself names.
pub async fn post(target: &Value, body: Value) -> Result<Value, String> {
    request(&bridge(target.as_str().unwrap_or_default())?, Some(body)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_redfish_path_goes_through_the_bridge() {
        for path in [
            "/redfish",
            "/redfish/v1/Systems/1",
            "/redfish/v1/EventService/SSE?after=0123456789abcdef.4",
        ] {
            assert_eq!(bridge(path), Ok(format!("/bmc{path}")));
        }
    }

    /// A Redfish body names its own action URLs, so the page follows paths a
    /// VM chose. None of them may leave the bridge.
    #[test]
    fn a_path_outside_the_bridge_is_refused() {
        for path in [
            "",
            "/api/vms",
            "redfish/v1",
            "/redfishing",
            "//elsewhere.example/redfish/v1",
            "https://elsewhere.example/redfish/v1",
            "/redfish/../api/vms",
            "/redfish/v1/..",
            "/redfish/./v1",
            "/redfish/%2e%2e/api/vms",
            "/redfish/..\\api",
            "/redfish/.\t./api/vms",
            "/redfish/v1#x",
        ] {
            assert!(bridge(path).is_err(), "{path}");
        }
    }

    /// The service's own words are quoted, and a proxy's error page is not
    /// shown as words.
    #[test]
    fn a_failure_says_whose_words_it_shows() {
        let redfish = r#"{"error": {"message": "General", "@Message.ExtendedInfo": [{"Message": "The VM is off."}]}}"#;
        assert_eq!(failure(409, redfish), "\u{201c}The VM is off.\u{201d}");
        let plain = r#"{"error": {"message": "Permission  denied."}}"#;
        assert_eq!(failure(403, plain), "\u{201c}Permission denied.\u{201d}");
        assert!(failure(503, "<!doctype html>").starts_with("VM access is unavailable (503)"));
        assert_eq!(failure(500, ""), "Request failed (500).");
    }
}
