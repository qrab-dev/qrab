use anyhow::{Context, Result, ensure};
use std::{net::SocketAddr, path::PathBuf};

#[derive(Clone)]
pub struct Config {
    pub listen: SocketAddr,
    /// The browser console's exact public origin, from `BMC_PUBLIC_URL`.
    pub origin: String,
    pub assets_dir: PathBuf,
    /// The VM's Redfish service, from `BMC_REDFISH_URL`: where users sign in
    /// and what `/bmc/redfish/*` forwards to.
    pub redfish_url: String,
}

/// Where the BMC listens unless `BMC_LISTEN` says otherwise.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:8080";

impl Config {
    pub fn from_env() -> Result<Self> {
        Self::from_vars(|name| std::env::var(name).ok())
    }

    /// Configuration from `var`, which returns a variable's value if set.
    /// Empty values count as unset.
    ///
    /// ```
    /// use bmc::config::Config;
    /// let vars = |pairs: &'static [(&str, &str)]| {
    ///     move |name: &str| pairs.iter().find(|(k, _)| *k == name).map(|(_, v)| v.to_string())
    /// };
    /// const PUBLIC: (&str, &str) = ("BMC_PUBLIC_URL", "https://VM.example/");
    /// let config = Config::from_vars(vars(&[PUBLIC])).unwrap();
    /// assert_eq!(config.origin, "https://vm.example");
    /// assert_eq!(config.redfish_url, "http://127.0.0.1:8081");
    /// assert!(Config::from_vars(vars(&[])).is_err());
    /// // Plain-HTTP loopback needs BMC_ALLOW_LOOPBACK_HTTP=true; other values
    /// // are errors that name the setting, as is an invalid BMC_LISTEN.
    /// const LOCAL: (&str, &str) = ("BMC_PUBLIC_URL", "http://localhost:8080");
    /// let local = Config::from_vars(vars(&[LOCAL, ("BMC_ALLOW_LOOPBACK_HTTP", "true")]));
    /// assert_eq!(local.unwrap().origin, "http://localhost:8080");
    /// assert!(Config::from_vars(vars(&[LOCAL])).is_err());
    /// let yes = Config::from_vars(vars(&[LOCAL, ("BMC_ALLOW_LOOPBACK_HTTP", "yes")]));
    /// assert!(yes.err().unwrap().to_string().contains("BMC_ALLOW_LOOPBACK_HTTP"));
    /// for listen in ["localhost", "0.0.0.0:8080"] {
    ///     let listen = Config::from_vars(|name| match name {
    ///         "BMC_LISTEN" => Some(listen.into()),
    ///         _ => vars(&[PUBLIC])(name),
    ///     });
    ///     assert!(listen.err().unwrap().to_string().contains("BMC_LISTEN"));
    /// }
    /// ```
    pub fn from_vars(var: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let var = |name: &str| var(name).filter(|value| !value.is_empty());
        let or = |name: &str, default: &str| var(name).unwrap_or_else(|| default.into());
        let listen: SocketAddr = or("BMC_LISTEN", DEFAULT_LISTEN)
            .parse()
            .context("BMC_LISTEN must be a socket address")?;
        ensure!(
            listen.ip().is_loopback(),
            "BMC_LISTEN serves plain HTTP and must be a loopback address"
        );
        let allow_http: bool = or("BMC_ALLOW_LOOPBACK_HTTP", "false")
            .parse()
            .context("BMC_ALLOW_LOOPBACK_HTTP must be true or false")?;
        let origin = var("BMC_PUBLIC_URL")
            .map(|url| public_origin(&url, allow_http))
            .transpose()?;
        Ok(Self {
            listen,
            origin: origin.context("BMC_PUBLIC_URL, the browser console's origin, is required")?,
            assets_dir: or(
                "BMC_ASSETS_DIR",
                concat!(env!("CARGO_MANIFEST_DIR"), "/assets"),
            )
            .into(),
            redfish_url: or("BMC_REDFISH_URL", "http://127.0.0.1:8081"),
        })
    }

    /// Whether cookies are `Secure`, with `__Host-` names: always, except for
    /// an explicit loopback-HTTP origin.
    pub fn https(&self) -> bool {
        !self.origin.starts_with("http://")
    }
}

/// An HTTP or HTTPS origin, in the form browsers send as `Origin`: the
/// scheme and host in lower case and the default port left out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    pub https: bool,
    /// An ASCII host name or IP address; IPv6 in brackets.
    pub host: String,
    pub port: u16,
}

impl Origin {
    /// `raw` as an origin: an `http` or `https` URL with an ASCII host and
    /// nothing after its authority but an optional `/`.
    ///
    /// ```
    /// use bmc::config::Origin;
    /// let origin = Origin::parse("HTTPS://VM.Example:443/").unwrap();
    /// assert_eq!(origin.to_string(), "https://vm.example");
    /// assert_eq!(Origin::parse("http://[::1]:8081").unwrap().port, 8081);
    /// for bad in ["ftp://vm", "https://user@vm", "https://vm/path", "https://vm?q", "https://vm#f", "https://", "vm", "https://ü.example"] {
    ///     assert!(Origin::parse(bad).is_none(), "{bad}");
    /// }
    /// ```
    pub fn parse(raw: &str) -> Option<Self> {
        let uri: axum::http::Uri = raw.parse().ok()?;
        let https = match uri.scheme_str()? {
            "http" => false,
            "https" => true,
            _ => return None,
        };
        if uri.path() != "/" || uri.query().is_some() || raw.contains(['@', '#']) {
            return None;
        }
        Some(Self {
            https,
            host: uri.host()?.to_ascii_lowercase(),
            port: uri.port_u16().unwrap_or(if https { 443 } else { 80 }),
        })
    }

    /// Whether the host is `localhost` or a loopback address.
    pub fn is_loopback(&self) -> bool {
        self.host == "localhost"
            || self
                .host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    }
}

impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (scheme, default) = if self.https {
            ("https", 443)
        } else {
            ("http", 80)
        };
        write!(f, "{scheme}://{}", self.host)?;
        if self.port != default {
            write!(f, ":{}", self.port)?;
        }
        Ok(())
    }
}

pub fn public_origin(raw: &str, allow_http: bool) -> Result<String> {
    let origin = Origin::parse(raw)
        .context("BMC_PUBLIC_URL must be an origin without credentials, path, query or fragment")?;
    ensure!(
        origin.https || (allow_http && origin.is_loopback()),
        "BMC_PUBLIC_URL must use HTTPS (BMC_ALLOW_LOOPBACK_HTTP=true allows a loopback HTTP origin)"
    );
    Ok(origin.to_string())
}
