use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use tokio::time::timeout;

use crate::core::{
    Assessment, AssessmentTarget, CreateAssessmentRequest, EnvironmentKind, TargetKind,
};

#[derive(Debug, thiserror::Error)]
pub enum ScopeError {
    #[error("Confirm authorization before creating an assessment")]
    AuthorizationRequired,
    #[error("Scope must contain at least one target")]
    EmptyScope,
    #[error("Each environment needs at least one target")]
    MissingTarget,
    #[error("A localhost target needs a port, such as localhost:3000")]
    LocalServicePortRequired,
    #[error("A local-service target must use localhost, 127.0.0.1, or ::1")]
    LocalServiceMustUseLoopback,
    #[error("A network target must be a CIDR range, such as 192.0.2.0/24")]
    InvalidNetworkRange,
    #[error("A network range cannot also have a single port")]
    NetworkPortNotAllowed,
    #[error("Scope contains unsupported control characters")]
    InvalidScopeCharacters,
    #[error("Scope must be 512 characters or fewer")]
    ScopeTooLong,
}

/// Initial gate for assessment setup. This does not authorize or execute network activity.
pub fn validate_assessment_request(request: &CreateAssessmentRequest) -> Result<(), ScopeError> {
    if !request.authorization_confirmed {
        return Err(ScopeError::AuthorizationRequired);
    }

    for environment in &request.environments {
        if environment.targets.is_empty() {
            return Err(ScopeError::MissingTarget);
        }
        for target in &environment.targets {
            validate_target(target)?;
        }
    }
    Ok(())
}

/// The shape rules for one saved target. Used when an assessment is created and
/// again just before every scan, so a changed or corrupted record is caught.
pub fn validate_target(target: &AssessmentTarget) -> Result<(), ScopeError> {
    let address = target.address.trim();
    if address.is_empty() {
        return Err(ScopeError::EmptyScope);
    }
    if address.chars().count() > 512 {
        return Err(ScopeError::ScopeTooLong);
    }
    if address.chars().any(char::is_control) {
        return Err(ScopeError::InvalidScopeCharacters);
    }
    match target.kind {
        TargetKind::LocalService => {
            let is_loopback = matches!(
                address.to_ascii_lowercase().as_str(),
                "localhost" | "127.0.0.1" | "::1"
            );
            if !is_loopback {
                return Err(ScopeError::LocalServiceMustUseLoopback);
            }
            if target.port.is_none() {
                return Err(ScopeError::LocalServicePortRequired);
            }
        }
        TargetKind::Host => {}
        TargetKind::Network => {
            if !address.contains('/') {
                return Err(ScopeError::InvalidNetworkRange);
            }
            if target.port.is_some() {
                return Err(ScopeError::NetworkPortNotAllowed);
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The scan gate. Every scan must pass `authorize_scan` before it opens a
// connection, whatever the screen sent. The limits below are the only place
// scan size and speed are decided.
// ---------------------------------------------------------------------------

/// The only ports redOps will try. Nothing is chosen from user input.
pub const COMMON_TCP_PORTS: [u16; 13] =
    [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 5432, 8080];
/// A first, lighter look at every address in a range.
pub const DEVICE_CHECK_PORTS: [u16; 4] = [22, 23, 80, 443];

/// The three kinds of scan redOps can run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ScanKind {
    SinglePort,
    HostPorts,
    NetworkRange,
}

/// Hard limits for one run, enforced in Rust whatever the screen asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanLimits {
    /// Most addresses one run may touch.
    pub max_addresses: u32,
    /// Most connection attempts one run may make (identifying a service counts as one).
    pub max_requests: u32,
    /// Most connection attempts allowed at the same moment.
    pub max_parallel: u32,
    /// How long to wait for one connection or reply.
    pub connect_timeout_ms: u64,
    /// The whole run is stopped, and not saved, after this long.
    pub max_run_seconds: u64,
}

impl ScanLimits {
    pub fn for_kind(kind: ScanKind) -> Self {
        match kind {
            ScanKind::SinglePort => Self {
                max_addresses: 1,
                max_requests: 2,
                max_parallel: 1,
                connect_timeout_ms: 3000,
                max_run_seconds: 10,
            },
            ScanKind::HostPorts => Self {
                max_addresses: 1,
                max_requests: (COMMON_TCP_PORTS.len() * 2) as u32,
                max_parallel: 4,
                connect_timeout_ms: 1200,
                max_run_seconds: 60,
            },
            ScanKind::NetworkRange => Self {
                max_addresses: 254,
                max_requests: 254 * (COMMON_TCP_PORTS.len() as u32) * 2,
                max_parallel: 32,
                connect_timeout_ms: 500,
                max_run_seconds: 600,
            },
        }
    }

    pub fn connect_timeout(&self) -> Duration {
        Duration::from_millis(self.connect_timeout_ms)
    }

    pub fn max_run(&self) -> Duration {
        Duration::from_secs(self.max_run_seconds)
    }
}

/// What the screen asks for. Rust treats every field as untrusted.
pub struct ScanRequest<'a> {
    pub kind: ScanKind,
    pub environment: EnvironmentKind,
    pub target_index: usize,
    /// The target as the screen showed it (for example "staging.example.com:443").
    /// If the saved target is different now, the scan is refused.
    pub expected_target: &'a str,
    /// For range scans: the user reviewed and confirmed the range.
    pub range_confirmed: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ScanDenied {
    #[error("Confirm authorization before running a scan")]
    AuthorizationRequired,
    #[error("That environment is not part of this assessment")]
    UnknownEnvironment,
    #[error("That target is not part of this assessment")]
    UnknownTarget,
    #[error(
        "This target changed after the screen was loaded. Reload the assessment and review it before scanning"
    )]
    TargetChanged,
    #[error("{0}")]
    WrongTargetKind(&'static str),
    #[error("Choose a port before checking this target")]
    PortRequired,
    #[error("Review and confirm the network range before starting")]
    RangeNotConfirmed,
    #[error(transparent)]
    InvalidTarget(#[from] ScopeError),
    #[error("{0}")]
    InvalidAddress(String),
    #[error("This scan would touch {requested} addresses; the limit is {limit}")]
    TooManyAddresses { requested: u64, limit: u32 },
    #[error("This scan would make {requested} connection attempts; the limit is {limit}")]
    TooManyRequests { requested: u64, limit: u32 },
    #[error("Could not find an address for {0}")]
    CouldNotResolve(String),
    #[error("{host} points to {address}, which redOps never scans ({reason})")]
    ForbiddenAddress {
        host: String,
        address: IpAddr,
        reason: &'static str,
    },
    #[error(
        "The scan was stopped after {0} seconds, the limit for this kind of scan. Nothing was saved"
    )]
    RunTimeLimit(u64),
}

impl From<ScanDenied> for String {
    fn from(error: ScanDenied) -> Self {
        error.to_string()
    }
}

/// A scan that passed every check. It carries exactly what may be scanned.
#[derive(Debug, Clone)]
pub struct ApprovedScan {
    pub kind: ScanKind,
    pub environment: EnvironmentKind,
    pub target: AssessmentTarget,
    pub limits: ScanLimits,
    /// Present for range scans: the numbers of the first and last address.
    pub range: Option<PrivateRange>,
}

/// The record saved with every run: what was approved, and the limits used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovedScope {
    pub version: u32,
    pub scan_kind: ScanKind,
    /// The saved target, as the user wrote it.
    pub target: String,
    pub port: Option<u16>,
    /// Every IP address this run was allowed to connect to.
    pub addresses: Vec<String>,
    pub limits: ScanLimits,
    pub approved_at: i64,
}

impl ApprovedScan {
    /// Builds the saved record once the exact addresses are known.
    pub fn scope(&self, addresses: Vec<String>) -> ApprovedScope {
        ApprovedScope {
            version: 1,
            scan_kind: self.kind,
            target: self.target.address.clone(),
            port: self.target.port,
            addresses,
            limits: self.limits,
            approved_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64,
        }
    }

    /// Every address of an approved range, in order.
    pub fn range_addresses(&self) -> Vec<String> {
        match &self.range {
            Some(range) => (range.first..=range.last)
                .map(|number| Ipv4Addr::from(number).to_string())
                .collect(),
            None => Vec::new(),
        }
    }
}

/// Matches how the screen writes a target, so the two can be compared.
pub fn target_label(target: &AssessmentTarget) -> String {
    match (target.kind, target.port) {
        (TargetKind::Network, _) | (_, None) => target.address.clone(),
        (_, Some(port)) => format!("{}:{port}", target.address),
    }
}

/// The one gate every scan passes before any connection is opened.
/// It reloads nothing itself: callers hand it the assessment they just read
/// from the database, so a change made after the screen loaded is noticed.
pub fn authorize_scan(
    assessment: &Assessment,
    request: &ScanRequest,
) -> Result<ApprovedScan, ScanDenied> {
    if !assessment.authorization_confirmed {
        return Err(ScanDenied::AuthorizationRequired);
    }
    let environment = assessment
        .environments
        .iter()
        .find(|item| item.kind == request.environment)
        .ok_or(ScanDenied::UnknownEnvironment)?;
    let target = environment
        .targets
        .get(request.target_index)
        .ok_or(ScanDenied::UnknownTarget)?;
    if target_label(target) != request.expected_target {
        return Err(ScanDenied::TargetChanged);
    }
    // Same shape rules as when the assessment was created, checked again now.
    validate_target(target)?;

    let limits = ScanLimits::for_kind(request.kind);
    let mut range = None;
    match request.kind {
        ScanKind::SinglePort => {
            if matches!(target.kind, TargetKind::Network) {
                return Err(ScanDenied::WrongTargetKind(
                    "Network range scans are not available for a single-port check. Choose one host and port.",
                ));
            }
            if target.port.is_none() {
                return Err(ScanDenied::PortRequired);
            }
            if matches!(target.kind, TargetKind::Host) {
                validate_host_name(&target.address).map_err(ScanDenied::InvalidAddress)?;
            }
        }
        ScanKind::HostPorts => {
            if !matches!(target.kind, TargetKind::Host) {
                return Err(ScanDenied::WrongTargetKind(
                    "Common-port discovery is available for saved host targets only",
                ));
            }
            validate_host_name(&target.address).map_err(ScanDenied::InvalidAddress)?;
        }
        ScanKind::NetworkRange => {
            if !matches!(target.kind, TargetKind::Network) {
                return Err(ScanDenied::WrongTargetKind(
                    "Network discovery needs a saved network-range target",
                ));
            }
            if !request.range_confirmed {
                return Err(ScanDenied::RangeNotConfirmed);
            }
            let parsed =
                parse_private_range(&target.address).map_err(ScanDenied::InvalidAddress)?;
            let addresses = parsed.count as u64;
            if addresses > u64::from(limits.max_addresses) {
                return Err(ScanDenied::TooManyAddresses {
                    requested: addresses,
                    limit: limits.max_addresses,
                });
            }
            // Worst case: every address answers and every common port is tried and identified.
            let requests = addresses * COMMON_TCP_PORTS.len() as u64 * 2;
            if requests > u64::from(limits.max_requests) {
                return Err(ScanDenied::TooManyRequests {
                    requested: requests,
                    limit: limits.max_requests,
                });
            }
            range = Some(parsed);
        }
    }

    Ok(ApprovedScan {
        kind: request.kind,
        environment: request.environment,
        target: target.clone(),
        limits,
        range,
    })
}

/// Reject URLs, paths, spaces, and malformed host names before making connections.
pub fn validate_host_name(host: &str) -> Result<(), String> {
    if host.is_empty()
        || host.len() > 253
        || host
            .chars()
            .any(|character| matches!(character, '/' | '\\' | '@' | ' ' | '\t' | '\n'))
    {
        return Err("Enter a host name or IP address, without a URL or path".to_string());
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }

    let valid_name = host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '-')
    });
    if valid_name {
        Ok(())
    } else {
        Err("Enter a valid host name or IP address".to_string())
    }
}

/// Addresses that are never scanned, even if a host name points at them.
/// Cloud "metadata" services live on 169.254.169.254, a common abuse target.
pub fn forbidden_reason(address: IpAddr) -> Option<&'static str> {
    let address = match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        other => other,
    };
    match address {
        _ if address.is_unspecified() => Some("an unspecified address"),
        _ if address.is_multicast() => Some("a multicast address"),
        IpAddr::V4(v4) if v4.is_broadcast() => Some("the broadcast address"),
        IpAddr::V4(v4) if v4.is_link_local() => Some("a link-local address"),
        IpAddr::V6(v6) if v6.is_unicast_link_local() => Some("a link-local address"),
        _ => None,
    }
}

/// Looks up a host name once, up front. The scan then connects to these exact
/// addresses, so the name cannot point somewhere else halfway through.
/// If any answer is forbidden, nothing is scanned.
pub async fn resolve_approved_host(
    host: &str,
    port: u16,
    limits: &ScanLimits,
) -> Result<Vec<IpAddr>, ScanDenied> {
    let lookup = timeout(
        limits.max_run().min(Duration::from_secs(5)),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| ScanDenied::CouldNotResolve(host.to_owned()))?
    .map_err(|_| ScanDenied::CouldNotResolve(host.to_owned()))?;

    let mut addresses: Vec<IpAddr> = Vec::new();
    for socket in lookup {
        let ip = socket.ip();
        if let Some(reason) = forbidden_reason(ip) {
            return Err(ScanDenied::ForbiddenAddress {
                host: host.to_owned(),
                address: ip,
                reason,
            });
        }
        if !addresses.contains(&ip) {
            addresses.push(ip);
        }
    }
    if addresses.is_empty() {
        return Err(ScanDenied::CouldNotResolve(host.to_owned()));
    }
    Ok(addresses)
}

/// Stops a whole run, and drops its work, if it takes longer than its limit.
pub async fn within_run_limit<T>(
    limits: &ScanLimits,
    run: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    match timeout(limits.max_run(), run).await {
        Ok(result) => result,
        Err(_) => Err(ScanDenied::RunTimeLimit(limits.max_run_seconds).to_string()),
    }
}

/// Like `within_run_limit`, but the clock stops while the scan is paused, so a
/// scan the user paused is not cut off for being slow.
pub async fn within_run_limit_controlled<T>(
    limits: &ScanLimits,
    control: &crate::jobs::ScanControl,
    run: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    tokio::pin!(run);
    let mut remaining = limits.max_run();
    loop {
        let started = std::time::Instant::now();
        tokio::select! {
            result = &mut run => return result,
            _ = tokio::time::sleep(remaining) => {
                return Err(ScanDenied::RunTimeLimit(limits.max_run_seconds).to_string());
            }
            _ = control.paused() => {
                remaining = remaining.saturating_sub(started.elapsed());
                control.not_paused().await;
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PrivateRange {
    pub first: u32,
    pub last: u32,
    pub count: usize,
}

/// Only small RFC1918 private ranges are accepted. The /24 limit keeps the first
/// network scan to at most 254 device addresses.
pub fn parse_private_range(value: &str) -> Result<PrivateRange, String> {
    let (address, prefix) = value
        .split_once('/')
        .ok_or_else(|| "Enter a private IPv4 range such as 192.168.1.0/24".to_string())?;
    let address = address
        .parse::<Ipv4Addr>()
        .map_err(|_| "Use an IPv4 network range such as 192.168.1.0/24".to_string())?;
    let prefix = prefix
        .parse::<u8>()
        .map_err(|_| "Use a range size between /24 and /30".to_string())?;
    if !(24..=30).contains(&prefix) {
        return Err("For now, choose a small range from /24 to /30".to_string());
    }

    let mask = u32::MAX << (32 - prefix);
    let address_number = u32::from(address);
    let network = address_number & mask;
    if network != address_number {
        return Err("Use the network address, such as 192.168.1.0/24".to_string());
    }
    let broadcast = network | !mask;
    let first = network + 1;
    let last = broadcast - 1;
    if !is_private_ipv4(Ipv4Addr::from(first)) || !is_private_ipv4(Ipv4Addr::from(last)) {
        return Err(
            "Only private local ranges (10.x, 172.16–31.x, or 192.168.x) are allowed".to_string(),
        );
    }

    Ok(PrivateRange {
        first,
        last,
        count: (last - first + 1) as usize,
    })
}

pub fn is_private_ipv4(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    octets[0] == 10
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{AssessmentEnvironment, AssessmentStatus, ScanProfile, ScanTrigger};

    fn target(kind: TargetKind, address: &str, port: Option<u16>) -> AssessmentTarget {
        AssessmentTarget {
            kind,
            address: address.to_owned(),
            port,
        }
    }

    fn assessment_with(target: AssessmentTarget, authorized: bool) -> Assessment {
        Assessment {
            id: "a1".to_owned(),
            name: "Test".to_owned(),
            environments: vec![AssessmentEnvironment {
                kind: EnvironmentKind::Development,
                targets: vec![target],
                trigger: ScanTrigger::Manual,
                profile: ScanProfile::Focused,
            }],
            status: AssessmentStatus::Draft,
            authorization_confirmed: authorized,
        }
    }

    fn ask(
        assessment: &Assessment,
        kind: ScanKind,
        index: usize,
        shown: &str,
        confirmed: bool,
    ) -> Result<ApprovedScan, ScanDenied> {
        authorize_scan(
            assessment,
            &ScanRequest {
                kind,
                environment: EnvironmentKind::Development,
                target_index: index,
                expected_target: shown,
                range_confirmed: confirmed,
            },
        )
    }

    // ---------- approved requests ----------

    #[test]
    fn approves_each_kind_of_scan_with_its_own_limits() {
        let single = assessment_with(
            target(TargetKind::LocalService, "localhost", Some(3000)),
            true,
        );
        let approved = ask(&single, ScanKind::SinglePort, 0, "localhost:3000", false).unwrap();
        assert_eq!(approved.limits, ScanLimits::for_kind(ScanKind::SinglePort));
        assert_eq!(approved.target.port, Some(3000));

        let host = assessment_with(target(TargetKind::Host, "staging.example.com", None), true);
        let approved = ask(&host, ScanKind::HostPorts, 0, "staging.example.com", false).unwrap();
        assert_eq!(approved.limits.max_parallel, 4);

        let range = assessment_with(target(TargetKind::Network, "192.168.1.0/24", None), true);
        let approved = ask(&range, ScanKind::NetworkRange, 0, "192.168.1.0/24", true).unwrap();
        assert_eq!(approved.limits.max_parallel, 32);
        assert_eq!(approved.range_addresses().len(), 254);
    }

    #[test]
    fn a_range_scan_lists_exactly_the_addresses_it_may_touch() {
        let range = assessment_with(target(TargetKind::Network, "10.1.2.0/30", None), true);
        let approved = ask(&range, ScanKind::NetworkRange, 0, "10.1.2.0/30", true).unwrap();
        assert_eq!(approved.range_addresses(), ["10.1.2.1", "10.1.2.2"]);

        let scope = approved.scope(approved.range_addresses());
        assert_eq!(scope.version, 1);
        assert_eq!(scope.scan_kind, ScanKind::NetworkRange);
        assert_eq!(scope.target, "10.1.2.0/30");
        assert_eq!(scope.addresses, ["10.1.2.1", "10.1.2.2"]);
        assert_eq!(scope.limits, approved.limits);
        assert!(scope.approved_at > 1_600_000_000);
    }

    #[test]
    fn the_range_limits_match_the_documented_numbers() {
        let limits = ScanLimits::for_kind(ScanKind::NetworkRange);
        assert_eq!(limits.max_addresses, 254);
        assert_eq!(limits.max_parallel, 32);
        assert_eq!(limits.connect_timeout_ms, 500);
        // A full /24 in the worst case fits inside the request limit, but nothing larger could.
        assert_eq!(
            limits.max_requests as usize,
            254 * COMMON_TCP_PORTS.len() * 2
        );
    }

    // ---------- refused requests ----------

    #[test]
    fn refuses_without_authorization() {
        let a = assessment_with(
            target(TargetKind::LocalService, "localhost", Some(1)),
            false,
        );
        assert!(matches!(
            ask(&a, ScanKind::SinglePort, 0, "localhost:1", false),
            Err(ScanDenied::AuthorizationRequired)
        ));
    }

    #[test]
    fn refuses_unknown_environment_and_target_number() {
        let a = assessment_with(target(TargetKind::LocalService, "localhost", Some(1)), true);
        assert!(matches!(
            authorize_scan(
                &a,
                &ScanRequest {
                    kind: ScanKind::SinglePort,
                    environment: EnvironmentKind::Staging,
                    target_index: 0,
                    expected_target: "localhost:1",
                    range_confirmed: false,
                }
            ),
            Err(ScanDenied::UnknownEnvironment)
        ));
        assert!(matches!(
            ask(&a, ScanKind::SinglePort, 7, "localhost:1", false),
            Err(ScanDenied::UnknownTarget)
        ));
    }

    #[test]
    fn refuses_when_the_saved_target_changed_after_the_screen_loaded() {
        let a = assessment_with(
            target(TargetKind::Host, "new-host.example.com", Some(443)),
            true,
        );
        // The screen still shows the old address, or the old port.
        for shown in [
            "old-host.example.com:443",
            "new-host.example.com:80",
            "new-host.example.com",
            "",
        ] {
            assert!(
                matches!(
                    ask(&a, ScanKind::SinglePort, 0, shown, false),
                    Err(ScanDenied::TargetChanged)
                ),
                "{shown:?} should be refused"
            );
        }
    }

    #[test]
    fn rechecks_the_saved_target_even_if_it_was_tampered_with_after_creation() {
        // A "local service" pointing at someone else's machine, as if edited in the database.
        let a = assessment_with(
            target(TargetKind::LocalService, "192.0.2.50", Some(80)),
            true,
        );
        assert!(matches!(
            ask(&a, ScanKind::SinglePort, 0, "192.0.2.50:80", false),
            Err(ScanDenied::InvalidTarget(
                ScopeError::LocalServiceMustUseLoopback
            ))
        ));

        let a = assessment_with(
            target(TargetKind::LocalService, "local\nhost", Some(80)),
            true,
        );
        assert!(matches!(
            ask(&a, ScanKind::SinglePort, 0, "local\nhost:80", false),
            Err(ScanDenied::InvalidTarget(
                ScopeError::InvalidScopeCharacters
            ))
        ));
    }

    #[test]
    fn refuses_malformed_host_names() {
        for address in [
            "http://example.com",
            "example.com/admin",
            "user@example.com",
            "a b.com",
            "-bad.com",
        ] {
            let a = assessment_with(target(TargetKind::Host, address, Some(80)), true);
            let shown = format!("{address}:80");
            assert!(
                matches!(
                    ask(&a, ScanKind::SinglePort, 0, &shown, false),
                    Err(ScanDenied::InvalidAddress(_))
                ),
                "{address} should be refused for a single-port check"
            );
            let a = assessment_with(target(TargetKind::Host, address, None), true);
            assert!(
                matches!(
                    ask(&a, ScanKind::HostPorts, 0, address, false),
                    Err(ScanDenied::InvalidAddress(_))
                ),
                "{address} should be refused for host discovery"
            );
        }
    }

    #[test]
    fn refuses_the_wrong_kind_of_target_for_each_scan() {
        let range = assessment_with(target(TargetKind::Network, "192.168.1.0/24", None), true);
        assert!(matches!(
            ask(&range, ScanKind::SinglePort, 0, "192.168.1.0/24", false),
            Err(ScanDenied::WrongTargetKind(_))
        ));
        assert!(matches!(
            ask(&range, ScanKind::HostPorts, 0, "192.168.1.0/24", false),
            Err(ScanDenied::WrongTargetKind(_))
        ));

        let host = assessment_with(target(TargetKind::Host, "example.com", Some(80)), true);
        assert!(matches!(
            ask(&host, ScanKind::NetworkRange, 0, "example.com:80", true),
            Err(ScanDenied::WrongTargetKind(_))
        ));

        let local = assessment_with(
            target(TargetKind::LocalService, "localhost", Some(80)),
            true,
        );
        assert!(matches!(
            ask(&local, ScanKind::HostPorts, 0, "localhost:80", false),
            Err(ScanDenied::WrongTargetKind(_))
        ));
    }

    #[test]
    fn a_single_port_check_needs_a_port() {
        let a = assessment_with(target(TargetKind::Host, "example.com", None), true);
        assert!(matches!(
            ask(&a, ScanKind::SinglePort, 0, "example.com", false),
            Err(ScanDenied::PortRequired)
        ));
    }

    #[test]
    fn a_range_scan_needs_confirmation_and_a_private_small_range() {
        let a = assessment_with(target(TargetKind::Network, "192.168.1.0/24", None), true);
        assert!(matches!(
            ask(&a, ScanKind::NetworkRange, 0, "192.168.1.0/24", false),
            Err(ScanDenied::RangeNotConfirmed)
        ));

        for range in [
            "8.8.8.0/24",
            "172.32.0.0/24",
            "192.168.0.0/16",
            "10.0.0.0/8",
            "192.168.1.0/31",
            "192.168.1.5/24",
            "192.168.1.0",
        ] {
            let a = assessment_with(target(TargetKind::Network, range, None), true);
            assert!(
                ask(&a, ScanKind::NetworkRange, 0, range, true).is_err(),
                "{range} should be refused"
            );
        }
    }

    #[test]
    fn denial_messages_are_clear_and_convert_to_text_for_the_screen() {
        let message: String = ScanDenied::TargetChanged.into();
        assert!(message.contains("changed"));
        assert!(
            ScanDenied::TooManyAddresses {
                requested: 1000,
                limit: 254
            }
            .to_string()
            .contains("254")
        );
    }

    // ---------- target label ----------

    #[test]
    fn target_label_matches_what_the_screen_shows() {
        assert_eq!(
            target_label(&target(TargetKind::Network, "10.0.0.0/24", None)),
            "10.0.0.0/24"
        );
        assert_eq!(
            target_label(&target(TargetKind::Host, "example.com", Some(443))),
            "example.com:443"
        );
        assert_eq!(
            target_label(&target(TargetKind::Host, "example.com", None)),
            "example.com"
        );
    }

    // ---------- host names and ranges ----------

    #[test]
    fn accepts_valid_host_names_and_ip_addresses() {
        for host in ["example.com", "my-host", "10.0.0.5", "::1", "a.b.c.d"] {
            assert!(
                validate_host_name(host).is_ok(),
                "{host} should be accepted"
            );
        }
    }

    #[test]
    fn rejects_urls_paths_and_malformed_host_names() {
        let too_long_label = "a".repeat(64);
        let too_long_name = format!("{}.com", "a".repeat(250));
        for host in [
            "",
            "http://example.com",
            "example.com/path",
            "user@example.com",
            "has space.com",
            "-leading.com",
            "trailing-.com",
            "double..dot",
            "under_score.com",
            too_long_label.as_str(),
            too_long_name.as_str(),
        ] {
            assert!(
                validate_host_name(host).is_err(),
                "{host:?} should be rejected"
            );
        }
    }

    #[test]
    fn accepts_small_private_ranges() {
        let range = parse_private_range("192.168.1.0/24").unwrap();
        assert_eq!(range.count, 254);
        assert_eq!(Ipv4Addr::from(range.first).to_string(), "192.168.1.1");
        assert_eq!(Ipv4Addr::from(range.last).to_string(), "192.168.1.254");
        assert_eq!(parse_private_range("10.0.0.0/30").unwrap().count, 2);
        assert!(parse_private_range("172.16.0.0/24").is_ok());
        assert!(parse_private_range("172.31.255.0/24").is_ok());
    }

    #[test]
    fn rejects_public_oversized_and_malformed_ranges() {
        for value in [
            "8.8.8.0/24",
            "172.15.0.0/24",
            "172.32.0.0/24",
            "192.168.0.0/16",
            "192.168.1.0/31",
            "192.168.1.5/24",
            "192.168.1.0",
            "192.168.1.0/abc",
            "not-an-ip/24",
            "::1/24",
            "",
        ] {
            assert!(
                parse_private_range(value).is_err(),
                "{value:?} should be rejected"
            );
        }
    }

    #[test]
    fn private_address_boundaries() {
        assert!(is_private_ipv4(Ipv4Addr::new(10, 1, 2, 3)));
        assert!(is_private_ipv4(Ipv4Addr::new(172, 16, 0, 1)));
        assert!(is_private_ipv4(Ipv4Addr::new(172, 31, 0, 1)));
        assert!(is_private_ipv4(Ipv4Addr::new(192, 168, 0, 1)));
        assert!(!is_private_ipv4(Ipv4Addr::new(172, 15, 0, 1)));
        assert!(!is_private_ipv4(Ipv4Addr::new(172, 32, 0, 1)));
        assert!(!is_private_ipv4(Ipv4Addr::new(192, 169, 0, 1)));
        assert!(!is_private_ipv4(Ipv4Addr::new(8, 8, 8, 8)));
    }

    // ---------- DNS names and special addresses ----------

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn special_addresses_are_never_scanned() {
        for text in [
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            "169.254.169.254",        // cloud metadata service
            "fe80::1",                // IPv6 link-local
            "::ffff:169.254.169.254", // the same metadata address written as IPv6
        ] {
            assert!(
                forbidden_reason(ip(text)).is_some(),
                "{text} should be forbidden"
            );
        }
    }

    #[test]
    fn ordinary_addresses_are_allowed() {
        for text in [
            "127.0.0.1",
            "::1",
            "10.0.0.1",
            "192.168.1.1",
            "8.8.8.8",
            "2001:db8::1",
        ] {
            assert!(
                forbidden_reason(ip(text)).is_none(),
                "{text} should be allowed"
            );
        }
    }

    #[tokio::test]
    async fn resolving_returns_the_exact_addresses_to_connect_to() {
        let limits = ScanLimits::for_kind(ScanKind::SinglePort);
        assert_eq!(
            resolve_approved_host("127.0.0.1", 80, &limits)
                .await
                .unwrap(),
            [ip("127.0.0.1")]
        );
        let local = resolve_approved_host("localhost", 80, &limits)
            .await
            .unwrap();
        assert!(!local.is_empty() && local.iter().all(|a| a.is_loopback()));
    }

    #[tokio::test]
    async fn a_name_or_address_that_resolves_somewhere_forbidden_is_refused() {
        let limits = ScanLimits::for_kind(ScanKind::SinglePort);
        for host in ["169.254.169.254", "0.0.0.0", "224.0.0.1"] {
            assert!(
                matches!(
                    resolve_approved_host(host, 80, &limits).await,
                    Err(ScanDenied::ForbiddenAddress { .. })
                ),
                "{host} should be refused"
            );
        }
    }

    #[tokio::test]
    async fn a_name_that_does_not_exist_is_refused_clearly() {
        let limits = ScanLimits::for_kind(ScanKind::SinglePort);
        // ".invalid" is reserved and can never resolve.
        let error = resolve_approved_host("redops-test.invalid", 80, &limits)
            .await
            .unwrap_err();
        assert!(matches!(error, ScanDenied::CouldNotResolve(_)), "{error}");
    }

    // ---------- the total time limit ----------

    #[tokio::test(start_paused = true)]
    async fn a_run_that_takes_too_long_is_stopped_and_reports_nothing_saved() {
        let limits = ScanLimits {
            max_run_seconds: 1,
            ..ScanLimits::for_kind(ScanKind::SinglePort)
        };
        let result: Result<(), String> = within_run_limit(&limits, async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok(())
        })
        .await;
        let error = result.unwrap_err();
        assert!(error.contains("stopped after 1 seconds"), "{error}");
        assert!(error.contains("Nothing was saved"), "{error}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_run_inside_its_limit_returns_its_result() {
        let limits = ScanLimits {
            max_run_seconds: 10,
            ..ScanLimits::for_kind(ScanKind::SinglePort)
        };
        let result = within_run_limit(&limits, async {
            tokio::time::sleep(Duration::from_secs(2)).await;
            Ok::<_, String>(42)
        })
        .await;
        assert_eq!(result.unwrap(), 42);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failing_run_passes_its_own_error_through() {
        let limits = ScanLimits::for_kind(ScanKind::SinglePort);
        let result: Result<(), String> =
            within_run_limit(&limits, async { Err("boom".to_owned()) }).await;
        assert_eq!(result.unwrap_err(), "boom");
    }

    // ---------- the run clock and pausing ----------

    #[tokio::test(start_paused = true)]
    async fn time_spent_paused_does_not_count_against_the_run_limit() {
        let limits = ScanLimits {
            max_run_seconds: 5,
            ..ScanLimits::for_kind(ScanKind::SinglePort)
        };
        let control = crate::jobs::ScanControl::new();

        let pauser = control.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            pauser.pause();
            tokio::time::sleep(Duration::from_secs(60)).await; // far longer than the limit
            pauser.resume();
        });

        let worker = control.clone();
        let result = within_run_limit_controlled(&limits, &control, async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            worker
                .checkpoint()
                .await
                .map_err(|_| "stopped".to_owned())?; // waits out the pause
            tokio::time::sleep(Duration::from_secs(3)).await;
            Ok("finished")
        })
        .await;
        assert_eq!(result, Ok("finished"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_scan_that_runs_too_long_is_still_stopped_by_the_controlled_limit() {
        let limits = ScanLimits {
            max_run_seconds: 2,
            ..ScanLimits::for_kind(ScanKind::SinglePort)
        };
        let control = crate::jobs::ScanControl::new();
        let result = within_run_limit_controlled(&limits, &control, async {
            tokio::time::sleep(Duration::from_secs(10)).await;
            Ok(())
        })
        .await;
        assert!(result.unwrap_err().contains("stopped after 2 seconds"));
    }
}
