//! Terminal helpers: interactivity, prompts, progress, and cost estimates

use std::io::IsTerminal;
use std::time::{Duration, Instant};

use can_opener_core::model::Usage;
use dialoguer::theme::ColorfulTheme;
use dialoguer::{Input, MultiSelect, Select};
use indicatif::{ProgressBar, ProgressStyle};

use crate::error::CliResult;

/// Whether prompts can be shown: stdin and stdout are both terminals
pub fn is_interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// Ask for a line of text; empty input is allowed only when `allow_empty`
pub fn ask(prompt: &str, allow_empty: bool) -> CliResult<String> {
    let value: String = Input::with_theme(&ColorfulTheme::default())
        .with_prompt(prompt)
        .allow_empty(allow_empty)
        .interact_text()?;

    Ok(value.trim().to_owned())
}

/// Ask the user to type `word` exactly (case-insensitive); returns whether they did
pub fn confirm_word(prompt: &str, word: &str) -> CliResult<bool> {
    let answer = ask(&format!("{prompt} (type \"{word}\")"), true)?;

    Ok(answer.eq_ignore_ascii_case(word))
}

/// Pick one of `items`; returns its index
pub fn select(prompt: &str, items: &[String], default: usize) -> CliResult<usize> {
    Ok(Select::with_theme(&ColorfulTheme::default())
        .with_prompt(prompt)
        .items(items)
        .default(default)
        .interact()?)
}

/// Pick any of `items`; returns the chosen indexes
pub fn multi_select(prompt: &str, items: &[(String, bool)]) -> CliResult<Vec<usize>> {
    Ok(MultiSelect::with_theme(&ColorfulTheme::default())
        .with_prompt(prompt)
        .items_checked(items.iter().map(|(label, on)| (label.as_str(), *on)))
        .interact()?)
}

/// A one-line stage progress display: a spinner in a terminal, plain lines elsewhere
pub struct Spinner {
    bar: Option<ProgressBar>,
    label: String,
    started: Instant,
}

impl Spinner {
    pub fn start(label: &str) -> Self {
        let bar = if std::io::stderr().is_terminal() {
            let bar = ProgressBar::new_spinner();

            bar.set_style(
                ProgressStyle::with_template("{spinner} {msg} {elapsed}")
                    .unwrap_or_else(|_| ProgressStyle::default_spinner()),
            );
            bar.set_message(label.to_owned());
            bar.enable_steady_tick(Duration::from_millis(100));
            Some(bar)
        } else {
            eprintln!("{label} ...");
            None
        };

        Self {
            bar,
            label: label.to_owned(),
            started: Instant::now(),
        }
    }

    /// End the line with how it went
    pub fn finish(self, outcome: &str) {
        let line = format!(
            "{} {outcome} ({})",
            self.label,
            format_duration(self.started.elapsed())
        );

        match self.bar {
            Some(bar) => {
                bar.set_style(
                    ProgressStyle::with_template("{msg}")
                        .unwrap_or_else(|_| ProgressStyle::default_spinner()),
                );
                bar.finish_with_message(line);
            }
            None => eprintln!("{line}"),
        }
    }
}

pub fn format_duration(duration: Duration) -> String {
    let secs = duration.as_secs();

    if secs >= 3600 {
        format!("{}h {:02}m", secs / 3600, secs % 3600 / 60)
    } else if secs >= 60 {
        format!("{}m {:02}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

pub fn format_tokens(count: u64) -> String {
    #[allow(clippy::cast_precision_loss)]
    let value = count as f64;

    if count >= 1_000_000 {
        format!("{:.1}M", value / 1_000_000.0)
    } else if count >= 1_000 {
        format!("{:.1}k", value / 1_000.0)
    } else {
        count.to_string()
    }
}

#[allow(clippy::suboptimal_flops)]
/// Rough cost in US dollars from a small price table; `None` for an unknown model
pub fn estimate_cost(model: &str, usage: &Usage) -> Option<f64> {
    let lower = model.to_ascii_lowercase();
    let (input, output) = if lower.contains("opus") {
        (5.0, 25.0)
    } else if lower.contains("sonnet") {
        (3.0, 15.0)
    } else if lower.contains("haiku") {
        (1.0, 5.0)
    } else {
        return None;
    };

    #[allow(clippy::cast_precision_loss)]
    let tokens = |count: u64| count as f64 / 1_000_000.0;
    let cost = tokens(usage.input_tokens) * input
        + tokens(usage.output_tokens) * output
        + tokens(usage.cache_read_input_tokens) * input * 0.1
        + tokens(usage.cache_creation_input_tokens) * input * 1.25;

    Some(cost)
}

/// `12.3k in / 4.1k out, about $0.42 (estimate)`
pub fn describe_usage(model: &str, usage: &Usage) -> String {
    let input =
        usage.input_tokens + usage.cache_read_input_tokens + usage.cache_creation_input_tokens;
    let tokens = format!(
        "{} in / {} out",
        format_tokens(input),
        format_tokens(usage.output_tokens)
    );

    match estimate_cost(model, usage) {
        Some(cost) => format!("{tokens}, about ${cost:.2} (estimate)"),
        None => tokens,
    }
}

pub const fn add_usage(total: &mut Usage, more: &Usage) {
    total.input_tokens += more.input_tokens;
    total.output_tokens += more.output_tokens;
    total.cache_read_input_tokens += more.cache_read_input_tokens;
    total.cache_creation_input_tokens += more.cache_creation_input_tokens;
}

#[cfg(test)]
mod tests {
    use can_opener_core::model::Usage;

    use super::{estimate_cost, format_tokens};

    #[test]
    fn opus_costs_five_and_twenty_five_per_million() {
        let usage = Usage {
            input_tokens: 1_000_000,
            output_tokens: 1_000_000,
            ..Usage::default()
        };

        let cost = estimate_cost("claude-opus-5-5", &usage).unwrap();

        assert!((cost - 30.0).abs() < 1e-9);
    }

    #[test]
    fn unknown_models_have_no_estimate() {
        assert!(estimate_cost("local-model", &Usage::default()).is_none());
    }

    #[test]
    fn tokens_are_abbreviated() {
        assert_eq!(format_tokens(999), "999");
        assert_eq!(format_tokens(12_300), "12.3k");
        assert_eq!(format_tokens(2_500_000), "2.5M");
    }
}
