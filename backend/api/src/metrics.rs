//! Thread-safe Prometheus metrics registry for `threatshield-api`.
//!
//! Renders the exact metric names monitored by Prometheus & Grafana:
//! - `threatshield_http_requests_total`
//! - `threatshield_http_request_duration_seconds`
//! - `threatshield_auth_attempts_total`
//! - `threatshield_scans_submitted_total`
//! - `threatshield_threats_detected_total`
//! - `threatshield_rate_limited_total`
//! - `threatshield_worker_heartbeat_timestamp_seconds`
//! - `threatshield_worker_active_jobs`
//! - `threatshield_db_up`
//! - `threatshield_redis_up`

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Mutex;

/// Duration histogram buckets in seconds for HTTP request latency.
const DURATION_BUCKETS_SECS: &[f64] = &[0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0];

#[derive(Default)]
struct HistogramState {
    buckets: Vec<u64>,
    count: u64,
    sum: f64,
}

impl HistogramState {
    fn new() -> Self {
        Self {
            buckets: vec![0; DURATION_BUCKETS_SECS.len()],
            count: 0,
            sum: 0.0,
        }
    }

    fn observe(&mut self, seconds: f64) {
        let clamped = if seconds.is_finite() && seconds >= 0.0 {
            seconds
        } else {
            0.0
        };
        self.count = self.count.saturating_add(1);
        self.sum += clamped;
        for (idx, bound) in DURATION_BUCKETS_SECS.iter().enumerate() {
            if clamped <= *bound {
                self.buckets[idx] = self.buckets[idx].saturating_add(1);
            }
        }
    }
}

/// Process-wide Prometheus metrics container.
pub struct MetricsRegistry {
    http_requests: Mutex<BTreeMap<(String, String, u16), u64>>,
    http_duration: Mutex<HistogramState>,
    auth_attempts: Mutex<BTreeMap<(String, String), u64>>,
    scans_submitted: Mutex<BTreeMap<String, u64>>,
    threats_detected: Mutex<BTreeMap<(String, String), u64>>,
    rate_limited_total: AtomicU64,
    worker_heartbeat_ts: AtomicI64,
    worker_active_jobs: AtomicU64,
    db_up: AtomicU64,
    redis_up: AtomicU64,
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self {
            http_requests: Mutex::new(BTreeMap::new()),
            http_duration: Mutex::new(HistogramState::new()),
            auth_attempts: Mutex::new(BTreeMap::new()),
            scans_submitted: Mutex::new(BTreeMap::new()),
            threats_detected: Mutex::new(BTreeMap::new()),
            rate_limited_total: AtomicU64::new(0),
            worker_heartbeat_ts: AtomicI64::new(0),
            worker_active_jobs: AtomicU64::new(0),
            db_up: AtomicU64::new(0),
            redis_up: AtomicU64::new(0),
        }
    }

    pub fn record_http_request(&self, method: &str, path: &str, status: u16, duration_secs: f64) {
        if let Ok(mut map) = self.http_requests.lock() {
            let key = (method.to_string(), path.to_string(), status);
            let entry = map.entry(key).or_insert(0);
            *entry = entry.saturating_add(1);
        }
        if let Ok(mut hist) = self.http_duration.lock() {
            hist.observe(duration_secs);
        }
    }

    pub fn record_auth_attempt(&self, action: &str, result: &str) {
        if let Ok(mut map) = self.auth_attempts.lock() {
            let key = (action.to_string(), result.to_string());
            let entry = map.entry(key).or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }

    pub fn record_scan_submitted(&self, kind: &str) {
        if let Ok(mut map) = self.scans_submitted.lock() {
            let entry = map.entry(kind.to_string()).or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }

    pub fn record_threat_detected(&self, category: &str, level: &str) {
        if let Ok(mut map) = self.threats_detected.lock() {
            let key = (category.to_string(), level.to_string());
            let entry = map.entry(key).or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }

    pub fn record_rate_limited(&self) {
        self.rate_limited_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_worker_telemetry(&self, heartbeat_ts: i64, active_jobs: u64) {
        self.worker_heartbeat_ts
            .store(heartbeat_ts, Ordering::Relaxed);
        self.worker_active_jobs
            .store(active_jobs, Ordering::Relaxed);
    }

    pub fn set_db_up(&self, up: bool) {
        self.db_up.store(u64::from(up), Ordering::Relaxed);
    }

    pub fn set_redis_up(&self, up: bool) {
        self.redis_up.store(u64::from(up), Ordering::Relaxed);
    }

    /// Renders all metrics in Prometheus text exposition format v0.0.4.
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(2048);

        out.push_str("# HELP threatshield_http_requests_total Total HTTP requests handled.\n");
        out.push_str("# TYPE threatshield_http_requests_total counter\n");
        if let Ok(map) = self.http_requests.lock() {
            for ((method, path, status), count) in map.iter() {
                out.push_str(&format!(
                    "threatshield_http_requests_total{{method=\"{}\",path=\"{}\",status=\"{}\"}} {}\n",
                    escape_label(method),
                    escape_label(path),
                    status,
                    count
                ));
            }
        }

        out.push_str(
            "# HELP threatshield_http_request_duration_seconds HTTP request latency histogram.\n",
        );
        out.push_str("# TYPE threatshield_http_request_duration_seconds histogram\n");
        if let Ok(hist) = self.http_duration.lock() {
            for (idx, bound) in DURATION_BUCKETS_SECS.iter().enumerate() {
                out.push_str(&format!(
                    "threatshield_http_request_duration_seconds_bucket{{le=\"{}\"}} {}\n",
                    bound, hist.buckets[idx]
                ));
            }
            out.push_str(&format!(
                "threatshield_http_request_duration_seconds_bucket{{le=\"+Inf\"}} {}\n",
                hist.count
            ));
            out.push_str(&format!(
                "threatshield_http_request_duration_seconds_sum {}\n",
                hist.sum
            ));
            out.push_str(&format!(
                "threatshield_http_request_duration_seconds_count {}\n",
                hist.count
            ));
        }

        out.push_str(
            "# HELP threatshield_auth_attempts_total Authentication attempts by action and result.\n",
        );
        out.push_str("# TYPE threatshield_auth_attempts_total counter\n");
        if let Ok(map) = self.auth_attempts.lock() {
            for ((action, result), count) in map.iter() {
                out.push_str(&format!(
                    "threatshield_auth_attempts_total{{action=\"{}\",result=\"{}\"}} {}\n",
                    escape_label(action),
                    escape_label(result),
                    count
                ));
            }
        }

        out.push_str(
            "# HELP threatshield_scans_submitted_total Security analysis scans submitted.\n",
        );
        out.push_str("# TYPE threatshield_scans_submitted_total counter\n");
        if let Ok(map) = self.scans_submitted.lock() {
            for (kind, count) in map.iter() {
                out.push_str(&format!(
                    "threatshield_scans_submitted_total{{kind=\"{}\"}} {}\n",
                    escape_label(kind),
                    count
                ));
            }
        }

        out.push_str(
            "# HELP threatshield_threats_detected_total Threats detected by category and level.\n",
        );
        out.push_str("# TYPE threatshield_threats_detected_total counter\n");
        if let Ok(map) = self.threats_detected.lock() {
            for ((category, level), count) in map.iter() {
                out.push_str(&format!(
                    "threatshield_threats_detected_total{{category=\"{}\",level=\"{}\"}} {}\n",
                    escape_label(category),
                    escape_label(level),
                    count
                ));
            }
        }

        out.push_str(
            "# HELP threatshield_rate_limited_total Requests rejected by rate limiting.\n",
        );
        out.push_str("# TYPE threatshield_rate_limited_total counter\n");
        out.push_str(&format!(
            "threatshield_rate_limited_total {}\n",
            self.rate_limited_total.load(Ordering::Relaxed)
        ));

        out.push_str(
            "# HELP threatshield_worker_heartbeat_timestamp_seconds Unix timestamp of last worker heartbeat.\n",
        );
        out.push_str("# TYPE threatshield_worker_heartbeat_timestamp_seconds gauge\n");
        out.push_str(&format!(
            "threatshield_worker_heartbeat_timestamp_seconds {}\n",
            self.worker_heartbeat_ts.load(Ordering::Relaxed)
        ));

        out.push_str(
            "# HELP threatshield_worker_active_jobs Active malware analysis jobs in isolated worker.\n",
        );
        out.push_str("# TYPE threatshield_worker_active_jobs gauge\n");
        out.push_str(&format!(
            "threatshield_worker_active_jobs {}\n",
            self.worker_active_jobs.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP threatshield_db_up PostgreSQL connectivity status (1=up, 0=down).\n");
        out.push_str("# TYPE threatshield_db_up gauge\n");
        out.push_str(&format!(
            "threatshield_db_up {}\n",
            self.db_up.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP threatshield_redis_up Redis connectivity status (1=up, 0=down).\n");
        out.push_str("# TYPE threatshield_redis_up gauge\n");
        out.push_str(&format!(
            "threatshield_redis_up {}\n",
            self.redis_up.load(Ordering::Relaxed)
        ));

        out
    }
}

fn escape_label(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_all_required_prometheus_metrics() {
        let reg = MetricsRegistry::new();
        reg.record_http_request("POST", "/api/v1/sms/analyze", 200, 0.042);
        reg.record_auth_attempt("login", "success");
        reg.record_scan_submitted("malware_apk");
        reg.record_threat_detected("sms_phishing", "high");
        reg.record_rate_limited();
        reg.set_worker_telemetry(1_700_000_000, 2);
        reg.set_db_up(true);
        reg.set_redis_up(false);

        let text = reg.render_prometheus();
        for name in [
            "threatshield_http_requests_total",
            "threatshield_http_request_duration_seconds",
            "threatshield_auth_attempts_total",
            "threatshield_scans_submitted_total",
            "threatshield_threats_detected_total",
            "threatshield_rate_limited_total",
            "threatshield_worker_heartbeat_timestamp_seconds",
            "threatshield_worker_active_jobs",
            "threatshield_db_up",
            "threatshield_redis_up",
        ] {
            assert!(text.contains(name), "missing metric {name}");
        }
        assert!(text.contains("threatshield_db_up 1"));
        assert!(text.contains("threatshield_redis_up 0"));
        assert!(text.contains("threatshield_worker_active_jobs 2"));
    }
}
