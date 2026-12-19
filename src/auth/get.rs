//! `auth get` subcommand: initiate a new OAuth grant flow.

use std::{
    borrow::Cow,
    collections::BTreeSet,
    fmt,
    io::{IsTerminal, stdout},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow, bail};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use clap::Parser;
use humantime::format_duration;
use log::debug;
use pimalaya_cli::printer::{Message, Printer};
use pimalaya_config::secret::Secret;
use secrecy::ExposeSecret;
use serde::{
    Deserialize, Serialize, Serializer,
    de::value::{Error, StringDeserializer},
};
use url::Url;

use io_oauth::{
    client::Oauth20ClientStdError,
    rfc6749::{
        auth_request::Oauth20AuthRequestParams,
        issue_access_token::{
            Oauth20AccessTokenErrorCode, Oauth20AccessTokenErrorParams,
            Oauth20AccessTokenSuccessParams,
        },
        state::Oauth20State,
    },
    rfc7636::pkce::{
        Oauth20PkceCodeChallenge, Oauth20PkceCodeChallengeMethod, Oauth20PkceCodeVerifier,
    },
    rfc8628::{
        auth::{Oauth20DeviceAuthRequestParams, Oauth20DeviceAuthSuccessParams},
        token::Oauth20DeviceAccessTokenRequestParams,
    },
};

use crate::{
    account::{Account, duration_from_expires_in},
    auth::resume::AuthResumeCommand,
    config::{GrantConfig, PkceConfig},
    guard::{self, bump_poll_interval, clamp_device_timing, connect_oauth},
};

/// Initiate a new OAuth 2.0 grant from scratch.
///
/// Runs `authorization-code` or `device` from the account config.
#[derive(Debug, Parser)]
pub struct AuthGetCommand;

impl AuthGetCommand {
    /// Runs the grant configured on the account and completes it into
    /// a stored access token (interactive shells chain into resume).
    pub fn execute(self, printer: &mut impl Printer, account: Account) -> Result<()> {
        if account.grant == GrantConfig::Device {
            return execute_device(printer, account);
        }

        let Some(authorization_endpoint) = &account.authorization_endpoint else {
            bail!("Missing endpoints.authorization in the account config");
        };

        let interactive = stdout().is_terminal();

        // NOTE: re-encode the random state in URL-safe base64 so it
        // round-trips through the redirect URI without escaping.
        let state = Oauth20State::default();
        let state = BASE64_URL_SAFE_NO_PAD.encode(state.expose());
        let state = Oauth20State::deserialize(StringDeserializer::<Error>::new(state)).unwrap();

        let pkce_code_challenge = match account.pkce {
            PkceConfig::S256 => Some(Oauth20PkceCodeChallenge::default()),
            PkceConfig::Plain => Some(Oauth20PkceCodeChallenge {
                method: Oauth20PkceCodeChallengeMethod::Plain,
                verifier: Oauth20PkceCodeVerifier::default(),
            }),
            PkceConfig::Off => None,
        };

        guard::ensure_oauth_endpoint(authorization_endpoint)?;
        let capture = interactive && !printer.is_json();
        let bound = account.bind_redirection(capture)?;
        let redirect_uri = bound.url;
        let endpoint = guard::strip_reserved_query(authorization_endpoint);
        let auth_uri = Oauth20AuthRequestParams {
            client_id: account.client_id.as_str().into(),
            redirect_uri: Some(Cow::from(redirect_uri.as_str())),
            scope: BTreeSet::from_iter(account.scopes.iter().map(Into::into)),
            state: Some(Cow::Borrowed(&state)),
            pkce_code_challenge: pkce_code_challenge.as_ref().map(Cow::Borrowed),
            extras: account
                .extras
                .iter()
                .filter(|(key, _)| !guard::is_reserved_auth_param(key))
                .map(|(key, value)| (key.as_str().into(), value.as_str().into()))
                .collect(),
        }
        .build_url(&endpoint);

        let authorization_uri = AuthorizationUri {
            authorization_uri: &auth_uri,
            state: &state,
            pkce_code_verifier: pkce_code_challenge
                .as_ref()
                .map(|challenge| &challenge.verifier),
            interactive,
        };

        // Non-interactive or JSON: print (or serialize) the request
        // and hand off to a manual `auth resume`. JSON stays a clean
        // structured object carrying the state and verifier, so only
        // the human output appends the ready-to-run command.
        if printer.is_json() || !interactive {
            printer.out(authorization_uri)?;

            if !printer.is_json() {
                println!();
                print_manual_resume(
                    &state,
                    pkce_code_challenge.as_ref().map(|c| &c.verifier),
                    &redirect_uri,
                );
            }

            return Ok(());
        }

        println!("{authorization_uri}");

        if guard::browser_url_allowed(auth_uri.as_str()) {
            if let Err(err) = open::that(auth_uri.as_str()) {
                println!("Cannot open your browser ({err})");
                println!("Click on the link to manually start the authorization process: {auth_uri}");
            }
        } else {
            println!("Refusing to open a non-HTTPS authorization URI.");
            println!("Click on the link to manually start the authorization process: {auth_uri}");
        }

        // A redirection the local listener cannot bind (a reverse-DNS
        // private-use scheme, as Fastmail's dynamic registration
        // mandates) dead-ends in the browser: hand off to a manual
        // `auth resume` rather than binding a listener that would fail
        // on the unknown scheme (no host, no inferable port).
        let Some(listener) = bound.listener else {
            println!();
            println!(
                "Ortie cannot capture the redirection {} automatically.",
                redirect_uri.as_str(),
            );
            print_manual_resume(
                &state,
                pkce_code_challenge.as_ref().map(|c| &c.verifier),
                &redirect_uri,
            );
            return Ok(());
        };

        println!("Wait for redirection...");

        let redirected_uri = match guard::accept_loopback_redirect(listener, &redirect_uri) {
            Ok(redirected_uri) => redirected_uri,
            Err(err) => {
                println!();
                println!("Ortie could not capture the redirection automatically ({err}).");
                print_manual_resume(
                    &state,
                    pkce_code_challenge.as_ref().map(|c| &c.verifier),
                    &redirect_uri,
                );
                return Ok(());
            }
        };

        let cmd = AuthResumeCommand {
            input: redirected_uri.to_string(),
            state: Some(state),
            pkce: pkce_code_challenge.map(|pkce| {
                String::from_utf8_lossy(pkce.verifier.expose()).into_owned()
            }),
            redirect_uri: Some(redirect_uri),
        };

        cmd.execute(printer, account)
    }
}

/// Prints the manual `auth resume` command that finishes the flow by
/// hand, filled with the flow's state and (when PKCE is enabled) code
/// verifier. Used whenever the local listener cannot capture the
/// redirect: a non-interactive shell, a private-use redirection
/// scheme, or a listener that failed to bind.
fn print_manual_resume(
    state: &Oauth20State,
    pkce: Option<&Oauth20PkceCodeVerifier>,
    redirect_uri: &Url,
) {
    let state = shell_single_quote(&String::from_utf8_lossy(state.expose()));
    let redirect_uri = shell_single_quote(redirect_uri.as_str());
    println!(
        "Once authorized, copy the URL your browser was redirected to, \
	 then run the resume subcommand:"
    );
    println!();
    match pkce {
        Some(verifier) => {
            let verifier = shell_single_quote(&String::from_utf8_lossy(verifier.expose()));
            println!(
                "> ortie auth resume --state {state} --pkce {verifier} --redirect-uri {redirect_uri} <REDIRECTED_URI>"
            );
        }
        None => {
            println!(
                "> ortie auth resume --state {state} --redirect-uri {redirect_uri} <REDIRECTED_URI>"
            );
        }
    }
}


/// Whether the redirection can be serviced by the local listener:
/// an http(s) URL bound to a loopback host. Any other redirection (a
/// reverse-DNS private-use scheme, as Fastmail's dynamic registration
/// mandates, or a remote host) dead-ends in the browser, so the flow
/// finishes by hand through `auth resume`.
#[cfg(test)]
fn is_loopback_redirect(uri: &Url) -> bool {
    guard::is_http_loopback(uri)
}

/// Printable outcome of the flow initiation: the authorization URI
/// with the state and PKCE verifier needed to resume it later.
#[derive(Serialize)]
pub struct AuthorizationUri<'a> {
    /// The composed authorization URI to open in a browser.
    authorization_uri: &'a Url,
    /// The generated CSRF state, to pass back to auth resume.
    #[serde(serialize_with = "serialize_state")]
    state: &'a Oauth20State,
    /// The generated PKCE code verifier, to pass back to auth resume.
    #[serde(serialize_with = "serialize_pkce_code_verifier")]
    pkce_code_verifier: Option<&'a Oauth20PkceCodeVerifier>,
    /// Whether the flow was initiated from an interactive shell.
    interactive: bool,
}

/// Serializes the CSRF state as its UTF-8 string form.
pub fn serialize_state<S: Serializer>(state: &Oauth20State, s: S) -> Result<S::Ok, S::Error> {
    let state = String::from_utf8_lossy(state.expose());
    s.serialize_str(&state)
}

/// Serializes the PKCE code verifier as its UTF-8 string form.
pub fn serialize_pkce_code_verifier<S: Serializer>(
    verifier: &Option<&Oauth20PkceCodeVerifier>,
    s: S,
) -> Result<S::Ok, S::Error> {
    match verifier {
        Some(verifier) => {
            let verifier = String::from_utf8_lossy(verifier.expose());
            s.serialize_str(&verifier)
        }
        None => s.serialize_none(),
    }
}

impl fmt::Display for AuthorizationUri<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = String::from_utf8_lossy(self.state.expose());
        writeln!(f, "Created authorization request with:")?;
        writeln!(f, " - state: {state}")?;

        if let Some(verifier) = &self.pkce_code_verifier {
            let verifier = String::from_utf8_lossy(verifier.expose());
            writeln!(f, " - pkce: {verifier}")?;
        }

        writeln!(f)?;
        if self.interactive {
            writeln!(f, "Sending authorization request to your browser:")
        } else {
            writeln!(f, "Click on the link to start the authorization process:")
        }?;

        writeln!(f, "{}", self.authorization_uri)
    }
}

fn execute_device(printer: &mut impl Printer, mut account: Account) -> Result<()> {
    let Some(device_endpoint) = account.device_authorization_endpoint.clone() else {
        bail!("Missing endpoints.device-authorization in the account config");
    };
    let Some(token_endpoint) = account.token_endpoint.clone() else {
        bail!("Missing endpoints.token in the account config");
    };

    let interactive = stdout().is_terminal();
    guard::ensure_oauth_endpoint(&device_endpoint)?;
    guard::ensure_oauth_endpoint(&token_endpoint)?;
    let params = Oauth20DeviceAuthRequestParams {
        client_id: account.client_id.as_str().into(),
        scope: BTreeSet::from_iter(account.scopes.iter().map(|s| Cow::from(s.as_str()))),
    };

    let client_secret = account.client_secret.clone().map(Secret::get).transpose()?;
    let mut device_client = connect_oauth(&device_endpoint, &account.tls, account.client_id.clone())?;
    device_client.client_secret = client_secret;

    let device = match device_client.request_device_auth(&device_endpoint, params)? {
        Ok(device) => device,
        Err(res) => {
            account.execute_on_issue_error_hook(&res);
            let err = anyhow!("Device authorization error (code {:?})", res.error);
            return Err(match (res.error_description, res.error_uri) {
                (None, None) => err,
                (Some(desc), None) => anyhow!("{desc}").context(err),
                (None, Some(uri)) => anyhow!("{uri}").context(err),
                (Some(desc), Some(uri)) => anyhow!("{desc}: {uri}").context(err),
            });
        }
    };

    let view = DeviceAuthorization {
        device_code: device.device_code.expose_secret().to_owned(),
        user_code: device.user_code.clone(),
        verification_uri: device.verification_uri.clone(),
        verification_uri_complete: device.verification_uri_complete.clone(),
        expires_in: device.expires_in,
        interval: device.interval,
        interactive,
    };

    if printer.is_json() || !interactive {
        printer.out(&view)?;
        if !printer.is_json() {
            println!();
            println!("Once authorized, run:");
            println!();
            println!(
                "> ortie auth resume {}",
                shell_single_quote(&view.device_code)
            );
        }
        return Ok(());
    }

    println!("{view}");
    let open_uri = device
        .verification_uri_complete
        .as_deref()
        .unwrap_or(device.verification_uri.as_str());
    if guard::browser_url_allowed(open_uri) {
        if let Err(err) = open::that(open_uri) {
            println!("Cannot open your browser ({err})");
            println!("Open {open_uri} and enter the code {}", device.user_code);
        }
    } else {
        println!("Refusing to open a non-HTTPS verification URI.");
        println!("Open {open_uri} and enter the code {}", device.user_code);
    }
    println!("Waiting for authorization...");
    complete_device_token_poll(printer, &mut account, &token_endpoint, &device)
}

pub(crate) fn complete_device_token_poll(
    printer: &mut impl Printer,
    account: &mut Account,
    token_endpoint: &Url,
    device: &Oauth20DeviceAuthSuccessParams,
) -> Result<()> {
    let client_secret = account.client_secret.clone().map(Secret::get).transpose()?;
    let (expires_in, interval_secs) = clamp_device_timing(device.expires_in, device.interval);
    let deadline = Instant::now() + Duration::from_secs(expires_in);
    let mut interval = Duration::from_secs(interval_secs);
    loop {
        thread::sleep(interval);
        if Instant::now() >= deadline {
            let err = Oauth20ClientStdError::DeviceCodeExpired;
            if let Some(params) = device_poll_client_error_hook_params(&err) {
                debug!("execute issue access token error hook");
                account.execute_on_issue_error_hook(&params);
            }
            return Err(err.into());
        }
        let mut client = connect_oauth(token_endpoint, &account.tls, account.client_id.clone())?;
        client.client_secret = client_secret.clone();
        match client.request_device_access_token(Oauth20DeviceAccessTokenRequestParams {
            client_id: account.client_id.as_str().into(),
            device_code: device.device_code.clone(),
        }) {
            Ok(Ok(res)) => return report_token_issued(printer, account, &res),
            Ok(Err(res)) => match res.error {
                Oauth20AccessTokenErrorCode::AuthorizationPending => continue,
                Oauth20AccessTokenErrorCode::SlowDown => interval = bump_poll_interval(interval),
                _ => {
                    debug!("execute issue access token error hook");
                    account.execute_on_issue_error_hook(&res);
                    let err = anyhow!("Issue access token error (code {:?})", res.error);
                    return Err(match (res.error_description, res.error_uri) {
                        (None, None) => err,
                        (Some(desc), None) => anyhow!("{desc}").context(err),
                        (None, Some(uri)) => anyhow!("{uri}").context(err),
                        (Some(desc), Some(uri)) => anyhow!("{desc}: {uri}").context(err),
                    });
                }
            },
            Err(err) => {
                if let Some(params) = device_poll_client_error_hook_params(&err) {
                    debug!("execute issue access token error hook");
                    account.execute_on_issue_error_hook(&params);
                }
                return Err(err.into());
            }
        }
    }
}

/// Client DeviceCodeExpired is the local deadline twin of server
/// `expired_token` (RFC 8628 §3.5).
pub(crate) fn device_poll_client_error_hook_params(
    err: &Oauth20ClientStdError,
) -> Option<Oauth20AccessTokenErrorParams> {
    match err {
        Oauth20ClientStdError::DeviceCodeExpired => Some(Oauth20AccessTokenErrorParams {
            error: Oauth20AccessTokenErrorCode::ExpiredToken,
            error_description: Some(
                "device code expired before the user completed authorization".into(),
            ),
            error_uri: None,
        }),
        _ => None,
    }
}

pub(crate) fn report_token_issued(
    printer: &mut impl Printer,
    account: &mut Account,
    res: &Oauth20AccessTokenSuccessParams,
) -> Result<()> {
    account.write_to_storage(res)?;
    debug!("execute issue access token success hook");
    account.execute_on_issue_success_hook(res);
    let msg = match res.expires_in {
        None => "Access token successfully issued (unknown expiry)".into(),
        Some(exp) => format!(
            "Access token successfully issued (expires in {})",
            format_duration(duration_from_expires_in(exp))
        ),
    };
    printer.out(Message::new(msg))
}


/// Single-quotes `s` for safe paste into a POSIX shell command line.
fn shell_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

#[derive(Serialize)]
struct DeviceAuthorization {
    device_code: String,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: Option<String>,
    expires_in: usize,
    interval: usize,
    interactive: bool,
}

impl fmt::Display for DeviceAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Created device authorization request with:")?;
        writeln!(f, " - user code: {}", self.user_code)?;
        writeln!(f, " - verification URI: {}", self.verification_uri)?;
        if let Some(uri) = &self.verification_uri_complete {
            writeln!(f, " - complete URI: {uri}")?;
        }
        if !self.interactive {
            writeln!(f, " - device code: {}", self.device_code)?;
        }
        writeln!(f, " - expires in: {}s", self.expires_in)?;
        writeln!(f, " - interval: {}s", self.interval)?;
        writeln!(f)?;
        writeln!(
            f,
            "Navigate to {} and enter the code {}",
            self.verification_uri, self.user_code
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_code_expired_maps_to_expired_token_hook_params() {
        let params =
            device_poll_client_error_hook_params(&Oauth20ClientStdError::DeviceCodeExpired)
                .expect("DeviceCodeExpired must fire on-issue error hook");
        assert_eq!(params.error, Oauth20AccessTokenErrorCode::ExpiredToken);
        assert!(
            params
                .error_description
                .as_deref()
                .is_some_and(|d| d.contains("expired"))
        );
    }

    #[test]
    fn network_client_errors_do_not_synthesize_hook_params() {
        let io_err = Oauth20ClientStdError::Io(std::io::Error::other("connection reset"));
        assert!(device_poll_client_error_hook_params(&io_err).is_none());
    }

    use io_oauth::rfc8628::auth::Oauth20DeviceAuthSuccessParams;
    use secrecy::ExposeSecret;

    #[test]
    fn shell_single_quote_wraps_and_escapes_embedded_quotes() {
        assert_eq!(shell_single_quote("plain"), "'plain'");
        assert_eq!(shell_single_quote("a;b&c"), "'a;b&c'");
        assert_eq!(shell_single_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_single_quote(""), "''");
    }

    #[test]
    fn device_display_hides_device_code_when_interactive() {
        let view = DeviceAuthorization {
            device_code: "device-secret".into(),
            user_code: "ABCD".into(),
            verification_uri: "https://example/device".into(),
            verification_uri_complete: None,
            expires_in: 900,
            interval: 5,
            interactive: true,
        };
        let text = view.to_string();
        assert!(!text.contains("device-secret"), "{text}");
        assert!(text.contains("ABCD"));
    }

    #[test]
    fn device_authorization_view_handles_missing_complete_uri() {
        let device = Oauth20DeviceAuthSuccessParams {
            device_code: "entra-device-secret".into(),
            user_code: "EUPEUAM9D".into(),
            verification_uri: "https://login.microsoft.com/device".into(),
            verification_uri_complete: None,
            expires_in: 900,
            interval: 5,
        };
        let view = DeviceAuthorization {
            device_code: device.device_code.expose_secret().to_owned(),
            user_code: device.user_code.clone(),
            verification_uri: device.verification_uri.clone(),
            verification_uri_complete: device.verification_uri_complete.clone(),
            expires_in: device.expires_in,
            interval: device.interval,
            interactive: true,
        };
        let text = view.to_string();
        assert!(!text.contains("complete URI:"), "{text}");
        assert!(!text.contains("entra-device-secret"), "{text}");
    }

    #[test]
    fn loopback_redirect_detects_localhost_only() {
        assert!(is_loopback_redirect(
            &"http://127.0.0.1:8080/callback".parse().unwrap()
        ));
        assert!(is_loopback_redirect(
            &"http://localhost/callback".parse().unwrap()
        ));
        assert!(!is_loopback_redirect(
            &"org.pimalaya.ortie://redirect".parse().unwrap()
        ));
        assert!(!is_loopback_redirect(
            &"https://example.com/callback".parse().unwrap()
        ));
        assert!(!is_loopback_redirect(
            &"https://127.0.0.1/callback".parse().unwrap()
        ));
    }
}
