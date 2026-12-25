//! `ych in HOST JOB [TEXT]` → `job.input` (spec §12.9). Card P3-07.

use anyhow::{Result, bail};
use clap::Args;
use ych_proto::interact::{InputItem, JobInputArgs, JobInputResult};

use crate::out::outln;
use crate::{Cli, api, connect, state_name};

/// Items are sent in this order: TEXT (or --secret), each --key, then --eof.
#[derive(Args, Debug, Default)]
pub struct InputOpts {
    /// Text to type; followed by end of line unless --raw
    pub text: Option<String>,
    /// Send TEXT without the end of line
    #[arg(long, requires = "text")]
    pub raw: bool,
    /// Send the host secret NAME (its value never leaves the host), then end of line
    #[arg(long, value_name = "NAME", conflicts_with = "text")]
    pub secret: Option<String>,
    /// Press a key (terminal jobs): Enter, Tab, Escape, Up, C-c, F1 ... (repeatable)
    #[arg(long = "key", value_name = "KEY")]
    pub keys: Vec<String>,
    /// Close the job's stdin after the other items (pipe jobs)
    #[arg(long)]
    pub eof: bool,
}

/// Build the `job.input` items in the documented order: the TEXT (as `{line}`,
/// or `{text}` with `--raw`) or `--secret NAME`, then each `--key`, then `{eof}`
/// (spec §12.9). No item at all is a local error, never a request.
fn items(opts: &InputOpts) -> Result<Vec<InputItem>> {
    let mut items = Vec::new();
    if let Some(text) = &opts.text {
        if opts.raw {
            items.push(InputItem { text: Some(text.clone()), ..Default::default() });
        } else {
            items.push(InputItem { line: Some(text.clone()), ..Default::default() });
        }
    } else if let Some(name) = &opts.secret {
        items.push(InputItem { secret: Some(name.clone()), ..Default::default() });
    }
    for key in &opts.keys {
        items.push(InputItem { key: Some(key.clone()), ..Default::default() });
    }
    if opts.eof {
        items.push(InputItem { eof: Some(true), ..Default::default() });
    }
    if items.is_empty() {
        bail!("ych in needs TEXT, --secret NAME, --key KEY or --eof");
    }
    Ok(items)
}

pub async fn run(cli: &Cli, host: &str, job: &str, opts: &InputOpts) -> Result<u8> {
    let args = JobInputArgs { job: job.to_owned(), items: items(opts)? };
    let r: JobInputResult = api(connect(cli, host)?.call("job.input", &args).await)?;
    if cli.json {
        outln!("{}", serde_json::to_string_pretty(&r)?);
    } else {
        // Card P3-07: `✎ HOST JOB n=<n> delivered|queued` and the job state.
        outln!("✎ {host} {job} n={} {} {}", r.n, if r.delivered { "delivered" } else { "queued" }, state_name(r.state));
    }
    // Delivered → 0; accepted but not delivered yet → 75 (like a running job).
    Ok(if r.delivered { 0 } else { 75 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn items_follow_the_documented_order() -> Result<()> {
        let opts = InputOpts {
            text: Some("hi".into()),
            raw: false,
            secret: None,
            keys: vec!["Enter".into(), "C-c".into()],
            eof: true,
        };
        let v = items(&opts)?;
        assert_eq!(v[0].line.as_deref(), Some("hi"));
        assert_eq!(v[1].key.as_deref(), Some("Enter"));
        assert_eq!(v[2].key.as_deref(), Some("C-c"));
        assert_eq!(v[3].eof, Some(true));
        let raw = InputOpts { text: Some("raw".into()), raw: true, ..Default::default() };
        assert_eq!(items(&raw)?[0].text.as_deref(), Some("raw"));
        assert!(items(&raw)?[0].line.is_none());
        let secret = InputOpts { secret: Some("pw".into()), ..Default::default() };
        assert_eq!(items(&secret)?[0].secret.as_deref(), Some("pw"));
        assert!(items(&InputOpts::default()).is_err());
        Ok(())
    }
}
