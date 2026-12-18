//! Small, controlled checks for services on one saved host.
//! Every scan here must first pass `safety::authorize_scan`.

use std::{
    net::IpAddr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use tokio::{net::TcpStream, task::JoinSet, time::timeout};
use uuid::Uuid;

use crate::{
    core::{Assessment, EnvironmentKind},
    jobs::{Finish, ScanControl},
    safety::{
        self, ApprovedScope, COMMON_TCP_PORTS, DEVICE_CHECK_PORTS, ScanDenied, ScanKind,
        ScanLimits, ScanRequest,
    },
};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoverHostRequest {
    pub assessment_id: String,
    pub environment: EnvironmentKind,
    pub target_index: usize,
    // The target as the screen showed it; a changed target is refused.
    pub expected_target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostDiscoveryRun {
    pub id: String,
    pub assessment_id: String,
    pub environment: EnvironmentKind,
    pub target: String,
    pub results: Vec<DiscoveredPort>,
    pub created_at: i64,
    // Runs saved before scope records existed have none.
    #[serde(default)]
    pub approved_scope: Option<ApprovedScope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredPort {
    pub port: u16,
    pub outcome: PortOutcome,
    pub duration_ms: u128,
    // Old saved scan results will not have this field yet.
    #[serde(default)]
    pub service: Option<ServiceIdentification>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceIdentification {
    pub name: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PortOutcome {
    Open,
    Closed,
    TimedOut,
    Unreachable,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoverNetworkRequest {
    pub assessment_id: String,
    pub environment: EnvironmentKind,
    pub target_index: usize,
    // The range as the screen showed it; a changed range is refused.
    pub expected_target: String,
    // The screen sets this only after the user reviews and confirms the range.
    pub confirmed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkDiscoveryRun {
    pub id: String,
    pub assessment_id: String,
    pub environment: EnvironmentKind,
    pub range: String,
    pub addresses_checked: usize,
    pub hosts: Vec<DiscoveredHost>,
    pub created_at: i64,
    #[serde(default)]
    pub approved_scope: Option<ApprovedScope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredHost {
    pub address: String,
    // A response means a port accepted or refused a TCP connection.
    pub responded: bool,
    pub results: Vec<DiscoveredPort>,
}

fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Checks a fixed set of TCP ports on one host already saved in the assessment.
pub async fn discover_host(
    assessment: &Assessment,
    request: &DiscoverHostRequest,
) -> Result<HostDiscoveryRun, String> {
    let (run, _) = discover_host_controlled(assessment, request, &ScanControl::new()).await?;
    Ok(run)
}

/// The same check, but the user can pause or stop it while it runs.
/// A stopped check returns the ports it finished, and says it was stopped.
pub async fn discover_host_controlled(
    assessment: &Assessment,
    request: &DiscoverHostRequest,
    control: &ScanControl,
) -> Result<(HostDiscoveryRun, Finish), String> {
    let approved = safety::authorize_scan(
        assessment,
        &ScanRequest {
            kind: ScanKind::HostPorts,
            environment: request.environment,
            target_index: request.target_index,
            expected_target: &request.expected_target,
            range_confirmed: false,
        },
    )?;
    // Look the name up once; every connection below goes to these exact addresses.
    let resolved = safety::resolve_approved_host(
        &approved.target.address,
        approved.target.port.unwrap_or(0),
        &approved.limits,
    )
    .await?;
    let scope = approved.scope(resolved.iter().map(IpAddr::to_string).collect());
    let address = resolved[0].to_string();

    let limits = approved.limits;
    control.set_total(COMMON_TCP_PORTS.len() as u32);
    let (results, finish) = safety::within_run_limit_controlled(&limits, control, async {
        let mut results = Vec::with_capacity(COMMON_TCP_PORTS.len());
        let mut finish = Finish::Completed;
        // Only a few connection attempts at a time, to avoid sending a burst of traffic.
        for port_group in COMMON_TCP_PORTS.chunks(limits.max_parallel as usize) {
            // Waits here while paused; once stopped, no new connection is opened.
            if control.checkpoint().await.is_err() {
                finish = Finish::Cancelled;
                break;
            }
            let mut attempts = JoinSet::new();
            for port in port_group {
                let address = address.clone();
                let port = *port;
                attempts.spawn(async move {
                    check_port_with_timeout(address, port, limits.connect_timeout()).await
                });
            }
            let (batch, stopped) = collect_batch(attempts, control).await?;
            control.add_done(batch.len() as u32);
            results.extend(batch);
            if stopped {
                finish = Finish::Cancelled;
                break;
            }
        }
        results.sort_by_key(|result| result.port);
        Ok((results, finish))
    })
    .await?;

    Ok((
        HostDiscoveryRun {
            id: Uuid::new_v4().to_string(),
            assessment_id: assessment.id.clone(),
            environment: request.environment,
            target: approved.target.address.clone(),
            results,
            created_at: now_seconds(),
            approved_scope: Some(scope),
        },
        finish,
    ))
}

/// Checks common TCP ports across one small, private IPv4 range the user confirmed.
pub async fn discover_network(
    assessment: &Assessment,
    request: &DiscoverNetworkRequest,
) -> Result<NetworkDiscoveryRun, String> {
    let (run, _) = discover_network_controlled(assessment, request, &ScanControl::new()).await?;
    Ok(run)
}

/// The same scan, but the user can pause or stop it while it runs.
/// A stopped scan returns the hosts it reached, and says it was stopped.
pub async fn discover_network_controlled(
    assessment: &Assessment,
    request: &DiscoverNetworkRequest,
    control: &ScanControl,
) -> Result<(NetworkDiscoveryRun, Finish), String> {
    let approved = safety::authorize_scan(
        assessment,
        &ScanRequest {
            kind: ScanKind::NetworkRange,
            environment: request.environment,
            target_index: request.target_index,
            expected_target: &request.expected_target,
            range_confirmed: request.confirmed,
        },
    )?;
    let addresses = approved.range_addresses();
    let scope = approved.scope(addresses.clone());
    let limits = approved.limits;

    let scan = safety::within_run_limit_controlled(
        &limits,
        control,
        scan_range(&addresses, &limits, control),
    )
    .await?;

    Ok((
        NetworkDiscoveryRun {
            id: Uuid::new_v4().to_string(),
            assessment_id: assessment.id.clone(),
            environment: request.environment,
            range: approved.target.address.clone(),
            addresses_checked: scan.addresses_checked,
            hosts: scan.hosts,
            created_at: now_seconds(),
            approved_scope: Some(scope),
        },
        scan.finish,
    ))
}

struct RangeScan {
    hosts: Vec<DiscoveredHost>,
    /// Addresses that were fully looked at. Fewer than the range if the scan was stopped.
    addresses_checked: usize,
    finish: Finish,
}

async fn scan_range(
    addresses: &[String],
    limits: &ScanLimits,
    control: &ScanControl,
) -> Result<RangeScan, String> {
    let mut host_results = vec![Vec::new(); addresses.len()];

    // First look for a response on four common ports across the selected range.
    let mut probes = Vec::with_capacity(addresses.len() * DEVICE_CHECK_PORTS.len());
    for (index, address) in addresses.iter().enumerate() {
        for port in DEVICE_CHECK_PORTS {
            probes.push((index, address.clone(), port));
        }
    }
    ensure_within_request_limit(probes.len(), limits)?;
    control.set_total(probes.len() as u32);
    let mut finish = Finish::Completed;
    if run_network_probes(&probes, &mut host_results, limits, control).await? {
        finish = Finish::Cancelled;
    }

    if finish == Finish::Completed {
        // Only try the rest of the common ports on addresses that replied above.
        let mut follow_up_probes = Vec::new();
        for (index, address) in addresses.iter().enumerate() {
            let replied = host_results[index]
                .iter()
                .any(|result| matches!(result.outcome, PortOutcome::Open | PortOutcome::Closed));
            if replied {
                for port in COMMON_TCP_PORTS {
                    if !DEVICE_CHECK_PORTS.contains(&port) {
                        follow_up_probes.push((index, address.clone(), port));
                    }
                }
            }
        }
        // Count what is actually about to be sent, not just the worst case.
        ensure_within_request_limit(probes.len() + follow_up_probes.len(), limits)?;
        control.set_total((probes.len() + follow_up_probes.len()) as u32);
        if run_network_probes(&follow_up_probes, &mut host_results, limits, control).await? {
            finish = Finish::Cancelled;
        }
    }

    let stopped = finish == Finish::Cancelled;
    let addresses_checked = if stopped {
        host_results
            .iter()
            .filter(|results| results.len() >= DEVICE_CHECK_PORTS.len())
            .count()
    } else {
        addresses.len()
    };
    let hosts = addresses
        .iter()
        .cloned()
        .zip(host_results)
        // A stopped scan must not list addresses it never reached as "no response".
        .filter(|(_, results)| !stopped || !results.is_empty())
        .map(|(address, mut results)| {
            results.sort_by_key(|result| result.port);
            let responded = results
                .iter()
                .any(|result| matches!(result.outcome, PortOutcome::Open | PortOutcome::Closed));
            DiscoveredHost {
                address,
                responded,
                results,
            }
        })
        .collect();
    Ok(RangeScan {
        hosts,
        addresses_checked,
        finish,
    })
}

// Each probe is one connection attempt, and an open port may add one more to identify it.
fn ensure_within_request_limit(probes: usize, limits: &ScanLimits) -> Result<(), String> {
    let worst_case = probes as u64 * 2;
    if worst_case > u64::from(limits.max_requests) {
        return Err(ScanDenied::TooManyRequests {
            requested: worst_case,
            limit: limits.max_requests,
        }
        .into());
    }
    Ok(())
}

// A port is called open only when the TCP connection succeeds.
pub(crate) async fn check_port_with_timeout(
    host: String,
    port: u16,
    duration: Duration,
) -> DiscoveredPort {
    let started = Instant::now();
    let outcome = match timeout(duration, TcpStream::connect((host.as_str(), port))).await {
        Ok(Ok(_stream)) => PortOutcome::Open,
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
            PortOutcome::Closed
        }
        Ok(Err(_)) => PortOutcome::Unreachable,
        Err(_) => PortOutcome::TimedOut,
    };
    let service = if matches!(outcome, PortOutcome::Open) {
        identify_service(&host, port, duration).await
    } else {
        None
    };

    DiscoveredPort {
        port,
        outcome,
        duration_ms: started.elapsed().as_millis(),
        service,
    }
}

/// Tries a small, read-only protocol greeting on an already open port.
pub async fn identify_service(
    host: &str,
    port: u16,
    timeout_length: Duration,
) -> Option<ServiceIdentification> {
    match port {
        21 | 22 | 25 | 110 | 143 => identify_greeting_service(host, port, timeout_length).await,
        23 => identify_telnet(host, timeout_length).await,
        53 => identify_dns(host, timeout_length).await,
        80 | 8080 => identify_http(host, port, timeout_length).await,
        3306 => identify_mysql(host, timeout_length).await,
        5432 => identify_postgres(host, timeout_length).await,
        // TLS and SMB need their own handshakes; keep their usual port label as a guess for now.
        _ => None,
    }
}

async fn identify_telnet(host: &str, timeout_length: Duration) -> Option<ServiceIdentification> {
    let stream = connect_with_timeout(host, 23, timeout_length).await?;
    let bytes = read_once(&stream, 128, timeout_length).await?;
    // Telnet servers often begin by negotiating options with these control bytes.
    let has_telnet_negotiation = bytes
        .windows(2)
        .any(|pair| pair[0] == 255 && (251..=254).contains(&pair[1]));
    has_telnet_negotiation.then(|| ServiceIdentification {
        name: "Telnet".to_string(),
        evidence: "Server started Telnet option negotiation".to_string(),
    })
}

async fn identify_greeting_service(
    host: &str,
    port: u16,
    timeout_length: Duration,
) -> Option<ServiceIdentification> {
    let stream = connect_with_timeout(host, port, timeout_length).await?;
    let bytes = read_once(&stream, 512, timeout_length).await?;
    let greeting = String::from_utf8_lossy(&bytes);
    let first_line = greeting.lines().next()?.trim();
    let service = match port {
        21 if first_line.starts_with("220") => "FTP",
        22 if first_line.starts_with("SSH-") => "SSH",
        25 if first_line.starts_with("220") => "SMTP",
        110 if first_line.to_ascii_uppercase().starts_with("+OK") => "POP3",
        143 if first_line.to_ascii_uppercase().starts_with("* OK") => "IMAP",
        _ => return None,
    };
    Some(ServiceIdentification {
        name: service.to_string(),
        evidence: format!("Server greeting: {}", safe_excerpt(first_line)),
    })
}

async fn identify_http(
    host: &str,
    port: u16,
    timeout_length: Duration,
) -> Option<ServiceIdentification> {
    let stream = connect_with_timeout(host, port, timeout_length).await?;
    let request = format!("HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    if !write_once(&stream, request.as_bytes(), timeout_length).await {
        return None;
    }
    let bytes = read_at_least(&stream, 5, 2048, timeout_length).await?;
    let response = String::from_utf8_lossy(&bytes);
    let status = response.lines().next()?.trim();
    if !status.starts_with("HTTP/") {
        return None;
    }
    let server = response.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("server").then(|| value.trim())
    });
    let evidence = match server {
        Some(server) => format!("{status}; Server: {}", safe_excerpt(server)),
        None => status.to_string(),
    };
    Some(ServiceIdentification {
        name: "HTTP".to_string(),
        evidence,
    })
}

async fn identify_mysql(host: &str, timeout_length: Duration) -> Option<ServiceIdentification> {
    let stream = connect_with_timeout(host, 3306, timeout_length).await?;
    let bytes = read_at_least(&stream, 6, 512, timeout_length).await?;
    // A normal MySQL greeting starts with protocol version 10, then a version string.
    if bytes.len() < 6 || bytes[4] != 10 {
        return None;
    }
    let version_bytes = bytes[5..].split(|byte| *byte == 0).next()?;
    let version = String::from_utf8_lossy(version_bytes);
    Some(ServiceIdentification {
        name: "MySQL".to_string(),
        evidence: format!("MySQL server greeting: {}", safe_excerpt(&version)),
    })
}

async fn identify_postgres(host: &str, timeout_length: Duration) -> Option<ServiceIdentification> {
    let stream = connect_with_timeout(host, 5432, timeout_length).await?;
    // PostgreSQL answers this standard request with S (SSL accepted) or N (not supported).
    const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 4, 210, 22, 47];
    if !write_once(&stream, &SSL_REQUEST, timeout_length).await {
        return None;
    }
    let response = read_once(&stream, 1, timeout_length).await?;
    match response.first().copied()? {
        b'S' => Some(ServiceIdentification {
            name: "PostgreSQL".to_string(),
            evidence: "PostgreSQL server accepted its SSL request".to_string(),
        }),
        b'N' => Some(ServiceIdentification {
            name: "PostgreSQL".to_string(),
            evidence: "PostgreSQL server answered its SSL request".to_string(),
        }),
        _ => None,
    }
}

async fn identify_dns(host: &str, timeout_length: Duration) -> Option<ServiceIdentification> {
    let stream = connect_with_timeout(host, 53, timeout_length).await?;
    // Ask for the reserved redops.invalid name, then check for a DNS-format reply.
    let mut query = vec![0, 0, 0x52, 0x4f, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["redops", "invalid"] {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    let message_length = (query.len() - 2) as u16;
    query[0..2].copy_from_slice(&message_length.to_be_bytes());
    if !write_once(&stream, &query, timeout_length).await {
        return None;
    }
    let response = read_at_least(&stream, 14, 514, timeout_length).await?;
    if response.get(2..4)? != [0x52, 0x4f] || response[4] & 0x80 == 0 {
        return None;
    }
    Some(ServiceIdentification {
        name: "DNS".to_string(),
        evidence: "DNS server answered a redops.invalid lookup".to_string(),
    })
}

async fn connect_with_timeout(
    host: &str,
    port: u16,
    timeout_length: Duration,
) -> Option<TcpStream> {
    timeout(timeout_length, TcpStream::connect((host, port)))
        .await
        .ok()?
        .ok()
}

async fn write_once(stream: &TcpStream, bytes: &[u8], timeout_length: Duration) -> bool {
    timeout(timeout_length, async {
        let mut written = 0;
        while written < bytes.len() {
            if stream.writable().await.is_err() {
                return false;
            }
            match stream.try_write(&bytes[written..]) {
                Ok(0) => return false,
                Ok(count) => written += count,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(_) => return false,
            }
        }
        true
    })
    .await
    .unwrap_or(false)
}

async fn read_once(stream: &TcpStream, limit: usize, timeout_length: Duration) -> Option<Vec<u8>> {
    timeout(timeout_length, async {
        let mut buffer = vec![0; limit];
        loop {
            stream.readable().await.ok()?;
            match stream.try_read(&mut buffer) {
                Ok(0) => return None,
                Ok(count) => {
                    buffer.truncate(count);
                    return Some(buffer);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(_) => return None,
            }
        }
    })
    .await
    .ok()?
}

// Wait until a protocol header is complete, while keeping the read size limited.
async fn read_at_least(
    stream: &TcpStream,
    minimum: usize,
    limit: usize,
    timeout_length: Duration,
) -> Option<Vec<u8>> {
    timeout(timeout_length, async {
        let mut bytes = Vec::with_capacity(limit);
        let mut buffer = [0; 512];
        while bytes.len() < minimum {
            stream.readable().await.ok()?;
            let remaining = (limit - bytes.len()).min(buffer.len());
            match stream.try_read(&mut buffer[..remaining]) {
                Ok(0) => return None,
                Ok(count) => bytes.extend_from_slice(&buffer[..count]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(_) => return None,
            }
        }
        Some(bytes)
    })
    .await
    .ok()?
}

// Keep evidence short and remove control characters before showing a server banner.
fn safe_excerpt(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_control())
        .take(120)
        .collect()
}

// Waits for every connection in the batch. The moment the scan is stopped, the
// connections still in flight are dropped, and only the ones already finished are kept.
// The flag is true when the batch was cut short.
async fn collect_batch<T: Send + 'static>(
    mut attempts: JoinSet<T>,
    control: &ScanControl,
) -> Result<(Vec<T>, bool), String> {
    let mut finished = Vec::new();
    loop {
        tokio::select! {
            _ = control.cancelled() => return Ok((finished, true)),
            next = attempts.join_next() => match next {
                Some(Ok(value)) => finished.push(value),
                Some(Err(error)) => return Err(format!("Port check task failed: {error}")),
                None => return Ok((finished, false)),
            },
        }
    }
}

// Keep the number of TCP attempts active at the same time within the approved limit.
// Returns true if the scan was stopped before every probe was made.
async fn run_network_probes(
    probes: &[(usize, String, u16)],
    host_results: &mut [Vec<DiscoveredPort>],
    limits: &ScanLimits,
    control: &ScanControl,
) -> Result<bool, String> {
    for group in probes.chunks(limits.max_parallel as usize) {
        // Waits here while paused; once stopped, no new connection is opened.
        if control.checkpoint().await.is_err() {
            return Ok(true);
        }
        let mut attempts = JoinSet::new();
        for (host_index, address, port) in group {
            let host_index = *host_index;
            let address = address.clone();
            let port = *port;
            let wait = limits.connect_timeout();
            attempts.spawn(async move {
                (
                    host_index,
                    check_port_with_timeout(address, port, wait).await,
                )
            });
        }
        let (batch, stopped) = collect_batch(attempts, control).await?;
        control.add_done(batch.len() as u32);
        for (host_index, port_result) in batch {
            host_results[host_index].push(port_result);
        }
        if stopped {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{
        AssessmentEnvironment, AssessmentStatus, AssessmentTarget, ScanProfile, ScanTrigger,
        TargetKind,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // ---------- evidence text ----------

    #[test]
    fn safe_excerpt_removes_control_characters_and_limits_length() {
        assert_eq!(
            safe_excerpt("SSH-2.0\r\n\x1b[31mOpenSSH"),
            "SSH-2.0[31mOpenSSH"
        );
        assert_eq!(safe_excerpt(&"x".repeat(500)).chars().count(), 120);
    }

    // ---------- older saved results ----------

    #[test]
    fn reads_older_saved_ports_without_a_service_field() {
        let old = r#"{"port":80,"outcome":"open","durationMs":12}"#;
        let port: DiscoveredPort = serde_json::from_str(old).unwrap();
        assert_eq!(port.port, 80);
        assert!(matches!(port.outcome, PortOutcome::Open));
        assert!(port.service.is_none());
    }

    #[test]
    fn reads_newer_saved_ports_with_a_service_field() {
        let new = r#"{"port":22,"outcome":"open","durationMs":3,
            "service":{"name":"SSH","evidence":"Server greeting: SSH-2.0"}}"#;
        let port: DiscoveredPort = serde_json::from_str(new).unwrap();
        assert_eq!(port.service.unwrap().name, "SSH");
    }

    // ---------- refusals before any network traffic ----------

    fn assessment_with(kind: TargetKind, address: &str, authorized: bool) -> Assessment {
        Assessment {
            id: "a1".to_owned(),
            name: "Test".to_owned(),
            environments: vec![AssessmentEnvironment {
                kind: EnvironmentKind::Development,
                targets: vec![AssessmentTarget {
                    kind,
                    address: address.to_owned(),
                    port: None,
                }],
                trigger: ScanTrigger::Manual,
                profile: ScanProfile::Focused,
            }],
            status: AssessmentStatus::Draft,
            authorization_confirmed: authorized,
        }
    }

    // `shown` is the target text the screen displayed when the user clicked.
    fn host_request(
        environment: EnvironmentKind,
        target_index: usize,
        shown: &str,
    ) -> DiscoverHostRequest {
        DiscoverHostRequest {
            assessment_id: "a1".to_owned(),
            environment,
            target_index,
            expected_target: shown.to_owned(),
        }
    }

    fn network_request(
        confirmed: bool,
        target_index: usize,
        shown: &str,
    ) -> DiscoverNetworkRequest {
        DiscoverNetworkRequest {
            assessment_id: "a1".to_owned(),
            environment: EnvironmentKind::Development,
            target_index,
            expected_target: shown.to_owned(),
            confirmed,
        }
    }

    #[tokio::test]
    async fn host_discovery_refuses_without_authorization() {
        let assessment = assessment_with(TargetKind::Host, "127.0.0.1", false);
        let error = discover_host(
            &assessment,
            &host_request(EnvironmentKind::Development, 0, "127.0.0.1"),
        )
        .await
        .unwrap_err();
        assert!(error.contains("authorization"));
    }

    #[tokio::test]
    async fn host_discovery_refuses_unknown_environment_target_and_wrong_kind() {
        let assessment = assessment_with(TargetKind::Host, "127.0.0.1", true);
        assert!(
            discover_host(
                &assessment,
                &host_request(EnvironmentKind::Staging, 0, "127.0.0.1")
            )
            .await
            .is_err()
        );
        assert!(
            discover_host(
                &assessment,
                &host_request(EnvironmentKind::Development, 5, "127.0.0.1")
            )
            .await
            .is_err()
        );

        let network = assessment_with(TargetKind::Network, "192.168.1.0/24", true);
        assert!(
            discover_host(
                &network,
                &host_request(EnvironmentKind::Development, 0, "192.168.1.0/24")
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn host_discovery_refuses_a_malformed_host_name() {
        let assessment = assessment_with(TargetKind::Host, "http://example.com/x", true);
        assert!(
            discover_host(
                &assessment,
                &host_request(EnvironmentKind::Development, 0, "http://example.com/x")
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn host_discovery_refuses_when_the_saved_target_is_not_what_the_screen_showed() {
        let assessment = assessment_with(TargetKind::Host, "127.0.0.1", true);
        let error = discover_host(
            &assessment,
            &host_request(EnvironmentKind::Development, 0, "10.9.9.9"),
        )
        .await
        .unwrap_err();
        assert!(error.contains("changed"), "{error}");
    }

    #[tokio::test]
    async fn network_discovery_refuses_unconfirmed_unauthorized_and_public_ranges() {
        let good = assessment_with(TargetKind::Network, "192.168.1.0/24", true);
        let error = discover_network(&good, &network_request(false, 0, "192.168.1.0/24"))
            .await
            .unwrap_err();
        assert!(error.contains("confirm"));

        let unauthorized = assessment_with(TargetKind::Network, "192.168.1.0/24", false);
        assert!(
            discover_network(&unauthorized, &network_request(true, 0, "192.168.1.0/24"))
                .await
                .is_err()
        );

        let public = assessment_with(TargetKind::Network, "8.8.8.0/24", true);
        assert!(
            discover_network(&public, &network_request(true, 0, "8.8.8.0/24"))
                .await
                .is_err()
        );

        let wrong_kind = assessment_with(TargetKind::Host, "127.0.0.1", true);
        assert!(
            discover_network(&wrong_kind, &network_request(true, 0, "127.0.0.1"))
                .await
                .is_err()
        );
    }

    // ---------- real connections to a fake server on this computer only ----------

    #[tokio::test]
    async fn open_port_is_reported_open() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let result =
            check_port_with_timeout("127.0.0.1".to_owned(), port, Duration::from_secs(2)).await;
        assert!(matches!(result.outcome, PortOutcome::Open));
        assert_eq!(result.port, port);
        // An ephemeral port has no known protocol, so no service is guessed.
        assert!(result.service.is_none());
    }

    #[tokio::test]
    async fn closed_port_is_reported_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener); // nothing is listening any more
        let result =
            check_port_with_timeout("127.0.0.1".to_owned(), port, Duration::from_secs(2)).await;
        assert!(matches!(result.outcome, PortOutcome::Closed));
        assert!(result.service.is_none());
    }

    /// Starts a one-shot fake server that sends `reply` after receiving a request.
    async fn fake_server(reply: &'static [u8]) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = [0u8; 512];
                let _ = socket.read(&mut buffer).await;
                let _ = socket.write_all(reply).await;
            }
        });
        port
    }

    #[tokio::test]
    async fn recognises_an_http_server_and_records_its_evidence() {
        let port = fake_server(b"HTTP/1.0 200 OK\r\nServer: TestServer/1.0\r\n\r\n").await;
        let service = identify_http("127.0.0.1", port, Duration::from_secs(2))
            .await
            .expect("should recognise HTTP");
        assert_eq!(service.name, "HTTP");
        assert!(service.evidence.contains("200 OK"));
        assert!(service.evidence.contains("TestServer/1.0"));
    }

    #[tokio::test]
    async fn does_not_call_a_non_http_server_http() {
        let port = fake_server(b"220 hello this is not a web server\r\n").await;
        assert!(
            identify_http("127.0.0.1", port, Duration::from_secs(2))
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn unknown_ports_are_not_guessed() {
        assert!(
            identify_service("127.0.0.1", 9, Duration::from_millis(200))
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn an_http_redirect_is_never_followed() {
        // A "trap" that must never be contacted, and a server that redirects to it.
        let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trap_port = trap.local_addr().unwrap().port();
        let reply =
            format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{trap_port}/secret\r\n\r\n");
        let port = fake_server(Box::leak(reply.into_boxed_str()).as_bytes()).await;

        let service = identify_http("127.0.0.1", port, Duration::from_secs(2))
            .await
            .expect("a redirect is still an HTTP answer");
        assert!(service.evidence.contains("302"));

        // Nothing connected to the address the redirect pointed at.
        let visit = timeout(Duration::from_millis(300), trap.accept()).await;
        assert!(visit.is_err(), "the redirect target was contacted");
    }

    #[test]
    fn a_scan_that_would_exceed_the_request_limit_is_refused_before_it_starts() {
        let limits = ScanLimits {
            max_requests: 100,
            ..ScanLimits::for_kind(ScanKind::NetworkRange)
        };
        assert!(ensure_within_request_limit(50, &limits).is_ok()); // 50 probes, up to 100 attempts
        let error = ensure_within_request_limit(51, &limits).unwrap_err();
        assert!(error.contains("limit is 100"), "{error}");
    }

    #[test]
    fn scan_results_carry_the_approved_scope_and_old_ones_load_without_it() {
        let old = r#"{"id":"n","assessmentId":"a","environment":"staging","range":"10.0.0.0/30",
            "addressesChecked":2,"hosts":[],"createdAt":1}"#;
        let run: NetworkDiscoveryRun = serde_json::from_str(old).unwrap();
        assert!(run.approved_scope.is_none());
    }

    // ---------- pausing and stopping ----------

    fn host_scan(shown: &str) -> (Assessment, DiscoverHostRequest) {
        (
            assessment_with(TargetKind::Host, shown, true),
            host_request(EnvironmentKind::Development, 0, shown),
        )
    }

    #[tokio::test]
    async fn a_host_scan_that_is_never_stopped_finishes_every_port() {
        let (a, request) = host_scan("127.0.0.1");
        let control = ScanControl::new();
        let (run, finish) = discover_host_controlled(&a, &request, &control)
            .await
            .unwrap();
        assert_eq!(finish, Finish::Completed);
        assert_eq!(run.results.len(), COMMON_TCP_PORTS.len());
        let total = COMMON_TCP_PORTS.len() as u32;
        assert_eq!(control.progress(), (total, total));
    }

    #[tokio::test]
    async fn a_host_scan_stopped_before_it_starts_checks_no_ports() {
        let (a, request) = host_scan("127.0.0.1");
        let control = ScanControl::new();
        control.cancel();
        let (run, finish) = discover_host_controlled(&a, &request, &control)
            .await
            .unwrap();
        assert_eq!(finish, Finish::Cancelled);
        assert!(run.results.is_empty(), "no check may start after a stop");
        assert_eq!(control.progress().0, 0);
        // The record still says exactly what had been approved.
        assert!(run.approved_scope.is_some());
    }

    #[tokio::test]
    async fn a_paused_host_scan_makes_no_progress_until_resumed() {
        let (a, request) = host_scan("127.0.0.1");
        let control = ScanControl::new();
        control.pause();
        let task_control = control.clone();
        let task =
            tokio::spawn(
                async move { discover_host_controlled(&a, &request, &task_control).await },
            );

        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!task.is_finished(), "a paused scan must not finish");
        assert_eq!(
            control.progress().0,
            0,
            "a paused scan must not make checks"
        );

        control.resume();
        let (run, finish) = task.await.unwrap().unwrap();
        assert_eq!(finish, Finish::Completed);
        assert_eq!(run.results.len(), COMMON_TCP_PORTS.len());
    }

    #[tokio::test]
    async fn a_range_scan_stopped_before_it_starts_reports_no_hosts_not_silent_hosts() {
        let a = assessment_with(TargetKind::Network, "10.0.0.0/30", true);
        let request = network_request(true, 0, "10.0.0.0/30");
        let control = ScanControl::new();
        control.cancel();

        let (run, finish) = discover_network_controlled(&a, &request, &control)
            .await
            .unwrap();
        assert_eq!(finish, Finish::Cancelled);
        // Addresses never reached must not be listed as "no response".
        assert!(run.hosts.is_empty());
        assert_eq!(run.addresses_checked, 0);
    }

    #[tokio::test]
    async fn stopping_drops_connections_still_waiting_and_keeps_the_finished_ones() {
        let control = ScanControl::new();
        let mut batch = JoinSet::new();
        batch.spawn(async { 1 });
        batch.spawn(async {
            tokio::time::sleep(Duration::from_secs(30)).await;
            2
        });

        let stopper = control.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            stopper.cancel();
        });
        let started = Instant::now();
        let (finished, stopped) = collect_batch(batch, &control).await.unwrap();

        assert!(stopped);
        assert_eq!(finished, [1], "the finished check is kept");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "stopping must not wait for slow connections"
        );
    }

    #[tokio::test]
    async fn a_batch_nobody_stops_returns_everything() {
        let control = ScanControl::new();
        let mut batch = JoinSet::new();
        for number in 0..5 {
            batch.spawn(async move { number });
        }
        let (mut finished, stopped) = collect_batch(batch, &control).await.unwrap();
        finished.sort();
        assert!(!stopped);
        assert_eq!(finished, [0, 1, 2, 3, 4]);
    }
}
