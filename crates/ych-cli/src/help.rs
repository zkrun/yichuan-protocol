//! `ych --help`: the commands by purpose, the everyday ones first. clap has
//! no headings for subcommands, so the list is written here; the texts are
//! the doc comments of `Cmd`.

use clap::Command;

const GROUPS: &[(&str, &[&str])] = &[
    ("Everyday commands", &["x", "sh", "wait", "out", "jobs"]),
    ("More about jobs", &["in", "screen", "kill"]),
    ("Files", &["cat", "ls", "edit", "put", "get"]),
    ("History", &["log", "undo", "journal", "pending"]),
    ("Connecting to a host", &["join", "enroll", "hosts", "whoami", "hello", "doctor"]),
    (
        "On the host itself",
        &[
            "up",
            "pair",
            "clients",
            "revoke",
            "uninstall",
            "secret",
            "token",
            "lockdown",
            "panic",
            "unlock",
            "prune",
            "daemon",
            "relay",
        ],
    ),
    ("Other", &["mcp", "guide", "schema", "call", "keygen", "fp"]),
];

const TEMPLATE: &str = "\
{about-with-newline}
{usage-heading} {usage}

{before-help}Options:
{options}";

pub fn grouped(cmd: Command) -> Command {
    let list = list(&cmd);
    cmd.before_help(list).help_template(TEMPLATE)
}

fn list(cmd: &Command) -> String {
    let mut text = String::from("Agents: `ych guide` prints the rules, the shortest way to start first.\n");
    for (heading, names) in GROUPS {
        text.push_str(&format!("\n{heading}:\n"));
        // Some commands exist on one system only.
        for sub in names.iter().filter_map(|name| cmd.find_subcommand(name)) {
            let about = sub.get_about().map(ToString::to_string).unwrap_or_default();
            text.push_str(&format!("  {:<11}{about}\n", sub.get_name()));
        }
    }
    text.push_str("\n`ych COMMAND --help` shows the options of a command.");
    text
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    /// A new command must be put into a group, or the help would not show it.
    #[test]
    fn every_command_is_listed_once() {
        let cmd = crate::Cli::command();
        let listed: Vec<&str> = GROUPS.iter().flat_map(|(_, names)| names.iter().copied()).collect();
        for sub in cmd.get_subcommands() {
            let count = listed.iter().filter(|name| **name == sub.get_name()).count();
            assert_eq!(count, usize::from(!sub.is_hide_set()), "{}", sub.get_name());
        }
    }

    #[test]
    fn everyday_commands_come_first() {
        let help = grouped(crate::Cli::command()).render_help().to_string();
        let at = |text: &str| help.find(text).unwrap_or_else(|| panic!("{text:?} missing in: {help}"));
        let order =
            ["Usage: ych", "ych guide", "\n  x  ", "\n  sh ", "\n  wait ", "\n  out ", "\n  jobs ", "\n  kill "];
        assert!(order.windows(2).all(|pair| at(pair[0]) < at(pair[1])), "{help}");
        assert!(at("\nOptions:\n") < at("--config <CONFIG>"), "{help}");
        assert!(help.contains(r#"[{"old":"a","new":"b"}]"#), "{help}");
        assert_eq!(help.matches("\n  x  ").count(), 1, "{help}");
    }
}
