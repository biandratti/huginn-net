//! The tables of a bench. All the benches print the same ones.
//!
//! `run_bench.sh` runs every bench some times, and sets `BENCH_RESULTS` to a file. Each bench adds its
//! numbers there, and writes the tables with the medians of all of them next to it, in `.tables`.

use crate::utils::paint::{GREEN, RED, YELLOW, paint};
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unit {
    Percent,
    /// How many in a second.
    Rate,
    Nanoseconds,
}

impl Unit {
    const ALL: [(Self, &str); 3] =
        [(Self::Percent, "percent"), (Self::Rate, "rate"), (Self::Nanoseconds, "ns")];

    fn text(self, value: f64) -> String {
        match self {
            // Cut and not rounded: it is 100 only if nothing is missing.
            Self::Percent => format!("{:.1}%", (value * 10.0 + 1e-6).floor() / 10.0),
            Self::Rate if value < 1e5 => format!("{:.1}K", value / 1e3),
            Self::Rate if value < 1e6 => format!("{:.0}K", value / 1e3),
            Self::Rate => format!("{:.2}M", value / 1e6),
            Self::Nanoseconds if value < 100.0 => format!("{value:.1} ns"),
            Self::Nanoseconds if value < 1e3 => format!("{value:.0} ns"),
            Self::Nanoseconds if value < 1e5 => format!("{:.2} us", value / 1e3),
            Self::Nanoseconds => format!("{:.0} us", value / 1e3),
        }
    }

    /// The color of a value, where `first` is the one of its row with one thread.
    fn color(self, value: f64, first: f64) -> Option<u8> {
        match self {
            Self::Percent if value >= 100.0 => Some(GREEN),
            Self::Percent if value >= 99.0 => Some(YELLOW),
            Self::Percent => Some(RED),
            Self::Rate if value > first * 1.05 => Some(GREEN),
            Self::Rate if value < first * 0.95 => Some(RED),
            Self::Rate | Self::Nanoseconds => None,
        }
    }
}

/// One number of a table.
#[derive(Clone)]
pub(crate) struct Cell {
    pub(crate) protocol: String,
    pub(crate) table: String,
    pub(crate) row: String,
    pub(crate) column: String,
    pub(crate) unit: Unit,
    pub(crate) value: f64,
}

impl Cell {
    fn line(&self) -> Result<String> {
        let unit = Unit::ALL.iter().find(|(unit, _)| *unit == self.unit);
        let (_, unit) = unit.ok_or("a unit without a name")?;
        let Self { protocol, table, row, column, value, .. } = self;
        Ok(format!("{protocol}\t{table}\t{row}\t{column}\t{unit}\t{value}\n"))
    }

    fn read(line: &str) -> Result<Self> {
        let parts: Vec<&str> = line.split('\t').collect();
        let [protocol, table, row, column, unit, value] = parts[..] else {
            return Err(format!("not a result: {line}").into());
        };
        let known = Unit::ALL.iter().find(|(_, name)| *name == unit);
        let (unit, _) = *known.ok_or_else(|| format!("unknown unit: {line}"))?;
        Ok(Self {
            protocol: protocol.to_string(),
            table: table.to_string(),
            row: row.to_string(),
            column: column.to_string(),
            unit,
            value: value.parse()?,
        })
    }
}

/// Prints the tables of `cells`, and adds them to the ones of the other benches and runs.
pub(crate) fn finish(cells: &[Cell]) -> Result<()> {
    println!("\n{}", tables(cells)?);
    let Some(results) = std::env::var_os("BENCH_RESULTS").map(PathBuf::from) else {
        return Ok(());
    };
    let lines: String = cells.iter().map(Cell::line).collect::<Result<_>>()?;
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(&results)?
        .write_all(lines.as_bytes())?;
    let all: Vec<Cell> = fs::read_to_string(&results)?
        .lines()
        .map(Cell::read)
        .collect::<Result<_>>()?;
    fs::write(results.with_extension("tables"), tables(&all)?)?;
    Ok(())
}

/// The different values of `key`, in the order of `cells`.
fn different<'a>(cells: &[&'a Cell], key: impl Fn(&'a Cell) -> &'a str) -> Vec<&'a str> {
    let mut found = Vec::new();
    for cell in cells {
        let value = key(cell);
        if !found.contains(&value) {
            found.push(value);
        }
    }
    found
}

/// The tables, with the median of the cells that are in the same place.
fn tables(cells: &[Cell]) -> Result<String> {
    let cells: Vec<&Cell> = cells.iter().collect();
    let mut text = String::new();
    for protocol in different(&cells, |cell| &cell.protocol) {
        text.push_str(&format!("{protocol}\n"));
        let cells = only(&cells, |cell| cell.protocol == protocol);
        for table in different(&cells, |cell| &cell.table) {
            let cells = only(&cells, |cell| cell.table == table);
            let columns = different(&cells, |cell| &cell.column);
            let titles: String = columns
                .iter()
                .map(|title| format!(" | {title:>9}"))
                .collect();
            let line = "-".repeat(titles.len().saturating_add(30));
            text.push_str(&format!("  {table:30}{titles}\n  {line}\n"));
            for row in different(&cells, |cell| &cell.row) {
                let cells = only(&cells, |cell| cell.row == row);
                text.push_str(&format!("  {row:30}"));
                let mut first = None;
                for column in &columns {
                    let cells = only(&cells, |cell| cell.column == *column);
                    let Some((unit, value)) = median(&cells) else {
                        return Err(format!("{protocol}, {row}: nothing for {column}").into());
                    };
                    let shown = format!("{:>9}", unit.text(value));
                    let shown = match unit.color(value, *first.get_or_insert(value)) {
                        Some(color) => paint(color, &shown),
                        None => shown,
                    };
                    text.push_str(&format!(" | {shown}"));
                }
                text.push('\n');
            }
            text.push('\n');
        }
    }
    Ok(text)
}

fn only<'a>(cells: &[&'a Cell], keep: impl Fn(&Cell) -> bool) -> Vec<&'a Cell> {
    cells.iter().copied().filter(|cell| keep(cell)).collect()
}

fn median(cells: &[&Cell]) -> Option<(Unit, f64)> {
    let unit = cells.first()?.unit;
    let mut values: Vec<f64> = cells.iter().map(|cell| cell.value).collect();
    values.sort_unstable_by(f64::total_cmp);
    let above = values.len() / 2;
    let below = values.len().checked_sub(1)? / 2;
    Some((unit, (values.get(below)? + values.get(above)?) / 2.0))
}
