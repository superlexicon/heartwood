use std::time::Duration;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct LatencySummary {
    pub name: String,
    pub samples: usize,
    pub aborts: u64,
    pub min_us: f64,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub max_us: f64,
    pub mean_us: f64,
    pub ops_per_sec: f64,
}

impl LatencySummary {
    pub fn from_durations(
        name: impl Into<String>,
        durations: &[Duration],
        wall_time: Option<Duration>,
    ) -> Self {
        Self::from_durations_with_aborts(name, durations, wall_time, 0)
    }

    pub fn from_durations_with_aborts(
        name: impl Into<String>,
        durations: &[Duration],
        wall_time: Option<Duration>,
        aborts: u64,
    ) -> Self {
        let name = name.into();
        if durations.is_empty() {
            return Self {
                name,
                samples: 0,
                aborts,
                min_us: 0.0,
                p50_us: 0.0,
                p95_us: 0.0,
                p99_us: 0.0,
                max_us: 0.0,
                mean_us: 0.0,
                ops_per_sec: 0.0,
            };
        }

        let mut micros: Vec<f64> = durations
            .iter()
            .map(|d| d.as_secs_f64() * 1_000_000.0)
            .collect();
        micros.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

        let n = micros.len();
        let sum_us: f64 = micros.iter().sum();
        let mean_us = sum_us / (n as f64);
        let ops_per_sec = match wall_time {
            Some(wt) if wt.as_secs_f64() > 0.0 => (n as f64) / wt.as_secs_f64(),
            _ => {
                if mean_us > 0.0 {
                    1_000_000.0 / mean_us
                } else {
                    0.0
                }
            }
        };

        Self {
            name,
            samples: n,
            aborts,
            min_us: micros[0],
            p50_us: percentile(&micros, 0.50),
            p95_us: percentile(&micros, 0.95),
            p99_us: percentile(&micros, 0.99),
            max_us: micros[n - 1],
            mean_us,
            ops_per_sec,
        }
    }

    pub fn print_row(&self) {
        println!(
            "| {:<58} | {:>7} | {:>6} | {:>9.1} | {:>9.1} | {:>9.1} | {:>9.1} | {:>11.1} |",
            self.name,
            self.samples,
            self.aborts,
            self.p50_us,
            self.p95_us,
            self.p99_us,
            self.mean_us,
            self.ops_per_sec
        );
    }
}

pub fn print_table_header(section_title: &str) {
    println!("\n### {section_title}");
    println!(
        "| {:<58} | {:>7} | {:>6} | {:>9} | {:>9} | {:>9} | {:>9} | {:>11} |",
        "Benchmark Case",
        "Samples",
        "Aborts",
        "p50 (µs)",
        "p95 (µs)",
        "p99 (µs)",
        "Mean (µs)",
        "Ops / sec"
    );
    println!(
        "|{:-<60}|{:-<9}|{:-<8}|{:-<11}|{:-<11}|{:-<11}|{:-<11}|{:-<13}|",
        "", "", "", "", "", "", "", ""
    );
}

fn percentile(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * q).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}
