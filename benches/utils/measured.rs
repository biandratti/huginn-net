//! What Criterion measured in this run, for the tables of `report`.

use crate::utils::report::{Cell, Unit};
use criterion::Criterion;
use serde_json::Value;
use std::error::Error;
use std::path::Path;
use std::time::SystemTime;
use std::{fs, io};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Where Criterion writes what it measures.
const FOLDER: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/criterion");

pub(crate) struct Measured {
    started: SystemTime,
}

impl Measured {
    pub(crate) fn start() -> (Self, Criterion) {
        let criterion = Criterion::default()
            .output_directory(Path::new(FOLDER))
            .configure_from_args();
        (Self { started: SystemTime::now() }, criterion)
    }

    /// A table with the time of each of `parts`, by the name of its bench. An iteration does each one
    /// `count` times.
    pub(crate) fn costs(
        &self,
        protocol: &str,
        table: &str,
        parts: &[(&str, &str)],
        count: usize,
    ) -> Result<Vec<Cell>> {
        let mut cells = Vec::new();
        for (row, bench) in parts {
            if let Some(time) = self.median(bench)? {
                cells.push(Cell {
                    protocol: protocol.to_string(),
                    table: table.to_string(),
                    row: row.to_string(),
                    column: "Time".to_string(),
                    unit: Unit::Nanoseconds,
                    value: time / count as f64,
                });
            }
        }
        Ok(cells)
    }

    /// Nanoseconds of an iteration. `None` if the bench was not measured in this run.
    pub(crate) fn median(&self, bench: &str) -> Result<Option<f64>> {
        let path = format!("{FOLDER}/{bench}/new/estimates.json");
        let written = match fs::metadata(&path) {
            Ok(file) => file.modified()?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if written < self.started {
            return Ok(None);
        }
        let estimates: Value = serde_json::from_slice(&fs::read(&path)?)?;
        let median = estimates
            .pointer("/median/point_estimate")
            .and_then(Value::as_f64)
            .ok_or_else(|| format!("no median in {path}"))?;
        Ok(Some(median))
    }
}
