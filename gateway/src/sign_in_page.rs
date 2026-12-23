//! The pages an operator sees in the browser. No script and nothing from
//! anywhere else. Every value that comes from a command is escaped.
use serde::Deserialize;

pub const STYLE: &str = include_str!("pages/page.css");
pub const ART: &str = include_str!("pages/art.svg");
/// The same idea in one line, for small screens.
pub const BAND: &str = include_str!("pages/band.svg");
/// The approved icon, byte for byte from GoreeCloud's brand-assets.
pub const ICON: &str = include_str!("pages/icon.svg");

/// The one change that this sign-in is for.
#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(tag = "action", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Change {
    ApproveDevice {
        account: String,
        device: String,
        /// Application, profile and name.
        collections: Vec<[String; 3]>,
    },
    RemoveDevice {
        account: String,
        device: String,
    },
    Release {},
}

/// How a sign-in ended, for the person in front of the browser.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ending {
    Accepted,
    NotAnOperator,
    NotFinished,
    Unavailable,
    /// An old or changed link. The real sign-in goes on.
    Stale,
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn page(title: &str, inside: &str) -> String {
    let title = escape(title);
    format!(
        r#"<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · Open Sync</title>
<link rel="icon" href="/icon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/page.css">
<body>
<div class="art"><picture><source media="(min-width: 60rem)" srcset="/art.svg"><img src="/band.svg" alt=""></picture></div>
<main>
<p class="name"><img src="/icon.svg" alt="">Open Sync</p>
<h1>{title}</h1>
{inside}
</main>
</body>
</html>
"#
    )
}

/// What is about to happen, with one way forward.
pub fn ask(change: &Change, address: &str) -> String {
    let row = |name: &str, value: &str| format!("<div><dt>{name}</dt><dd>{value}</dd></div>");
    let (title, lead, rows) = match change {
        Change::ApproveDevice {
            account,
            device,
            collections,
        } => {
            let data: String = collections
                .iter()
                .map(|[app, profile, name]| {
                    let profile = match profile.as_str() {
                        "default" => String::new(),
                        other => format!(" ({})", escape(other)),
                    };
                    format!("<span>{}: {}{profile}</span>", escape(app), escape(name))
                })
                .collect();
            let title = format!("Let {device} sync?");
            let rows = row("Person", &escape(account)) + &row("Data", &data);
            (title, "It joins the approved devices.", rows)
        }
        Change::RemoveDevice { account, device } => (
            format!("Stop {device} from syncing?"),
            "It needs a new approval before it can sync again.",
            row("Person", &escape(account)),
        ),
        Change::Release {} => (
            "Let everyone sync again?".into(),
            "This ends the lock-out, or accepts the restored or new database.",
            String::new(),
        ),
    };
    let rows = if rows.is_empty() {
        rows
    } else {
        format!("<dl>{rows}</dl>")
    };
    let address = escape(address);
    page(
        &title,
        &format!(
            r#"<p class="lead">{lead}</p>
{rows}
<a class="main" href="{address}" rel="noreferrer">Sign in with Identity</a>
<p class="under">Your password goes to Identity, never to Open Sync.</p>
<p class="help">Did you not start this? Close the page, and nothing changes.</p>"#
        ),
    )
}

pub fn end(ending: Ending) -> String {
    let (title, lead) = match ending {
        Ending::Accepted => (
            "You are signed in",
            "Open Sync makes the change now. The terminal shows the result. You can close this page.",
        ),
        Ending::NotAnOperator => (
            "Nothing was changed",
            "This account is not allowed to make this change. To use another one, start the command again.",
        ),
        Ending::NotFinished => (
            "Nothing was changed",
            "The sign-in was not finished. To try again, start the command again.",
        ),
        Ending::Unavailable => (
            "Nothing was changed",
            "Identity did not answer. Try again later.",
        ),
        Ending::Stale => (
            "This link does not work",
            "Each link works for one sign-in. Open the newest one from the terminal.",
        ),
    };
    page(title, &format!(r#"<p class="lead">{lead}</p>"#))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_names_the_change_and_escapes_every_value() {
        let odd = "<b>\"x\"&'";
        let change = Change::ApproveDevice {
            account: odd.into(),
            device: odd.into(),
            collections: vec![
                ["browser".into(), "default".into(), "settings".into()],
                [odd.into(), odd.into(), odd.into()],
            ],
        };
        let shown = ask(&change, "https://identity.example.invalid/auth?a=1&b=2");
        assert!(!shown.contains("<b>") && !shown.contains("\"x\""));
        assert_eq!(shown.matches("&lt;b&gt;&quot;x&quot;&amp;&#39;").count(), 6);
        assert!(shown.contains("<span>browser: settings</span>"));
        assert!(shown.contains(r#"href="https://identity.example.invalid/auth?a=1&amp;b=2""#));
        for (change, words) in [
            (
                Change::RemoveDevice {
                    account: "alex".into(),
                    device: "laptop".into(),
                },
                "Stop laptop from syncing?",
            ),
            (Change::Release {}, "Let everyone sync again?"),
        ] {
            assert!(ask(&change, "https://x.invalid/").contains(words));
        }
        // Nothing on a page runs, and nothing comes from elsewhere.
        for shown in [shown, end(Ending::Accepted), end(Ending::Stale)] {
            for never in ["<script", "http://", "src=\"h", "style=", "onclick"] {
                assert!(!shown.contains(never), "{never}");
            }
        }
    }

    #[test]
    fn only_the_known_changes_are_accepted() {
        let read = |text: &str| serde_json::from_str::<Change>(text).is_ok();
        assert!(read(r#"{"action":"release"}"#));
        assert!(read(
            r#"{"action":"remove-device","account":"a","device":"d"}"#
        ));
        for text in [
            "{}",
            r#"{"action":"lock-out"}"#,
            r#"{"action":"release","device":"d"}"#,
            r#"{"action":"remove-device","account":"a"}"#,
            r#"{"action":"approve-device","account":"a","device":"d","collections":[["x","y"]]}"#,
        ] {
            assert!(!read(text), "{text}");
        }
    }
}
