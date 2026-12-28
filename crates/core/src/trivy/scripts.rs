//! What runs on the server: how Trivy gets there and out, and how it looks without getting in the way.
use super::{Action, Checks, Counts, Place, Target, KEY_SEAL, STOLEN};
use crate::{
    docker::checked,
    error::{Code, Result as Plain},
    ssh::q,
    work::{say, Fault, Result, Said, Seen, Teller, START},
};

const NO_PACKAGE: i32 = 110;
const NO_KEY: i32 = 111;
const OTHER_KEY: i32 = 112;
const NOT_INSTALLED: i32 = 113;
const IS_STOLEN: i32 = 114;
const NOT_OURS: i32 = 115;
const MISSING: i32 = 116;
const NO_ROOM: i32 = 117;
const NO_CONTAINERS: i32 = 118;
const NO_DATABASE: i32 = 120;
const NOTHING: i32 = 121;
const NOT_REMOVED: i32 = 122;
const NOT_THERE: i32 = 123;
const NO_ANSWER: i32 = 124;

/// Only a Trivy that came in a package is used. One that somebody copied by hand is not even run to ask
/// for its version, because some of those that went around stole credentials.
const FIND: &str = r#"
manager=; if has dnf && has rpm; then manager=dnf; elif has apt-get && has dpkg; then manager=apt; fi
version() {
  [ -x "$trivy" ] || return 1
  case $manager in
    # When it belongs to no package, rpm says so where the version goes.
    dnf) r=$(rpm -qf --qf '%{VERSION}' "$trivy" 2>/dev/null) || return 1; printf %s "$r";;
    apt) dpkg -S "$trivy" >/dev/null 2>&1 && dpkg-query -W -f '${Version}' trivy 2>/dev/null;;
    *) return 1;;
  esac
}
is_stolen() { for s in $stolen; do case "$1" in "$s"|"$s"[-+~]*) return 0;; esac; done; return 1; }
free_disk() { p=$state; while [ ! -d "$p" ]; do p=$(dirname "$p"); done; df -Pm "$p" 2>/dev/null | awk 'NR == 2 { print $4 }'; }
free_memory() { awk '$1 == "MemAvailable:" { print int($2 / 1024) }' "$proc/meminfo" 2>/dev/null; }
made() { sed -n 's/.*"UpdatedAt" *: *"\([^"]*\)".*/\1/p' "$cache/db/metadata.json" 2>/dev/null | head -n 1; }
box='{{.Name}} {{.Config.Image}} {{if index .Config.Labels "com.docker.compose.project"}}yes{{else}}no{{end}} {{.Image}}'
boxes() { ids=$(lim 20 docker ps --quiet --no-trunc 2>/dev/null) || return 1; [ -z "$ids" ] || lim 30 docker inspect --format "$box" $ids 2>/dev/null; }
"#;

fn set(place: &Place) -> String {
    format!(
        "state={}; etc={}; proc={}; trivy={}; stolen={}; seal={}; cache=\"$state/cache\"\n",
        q(&place.state),
        q(&place.etc),
        q(&place.proc),
        q(&place.trivy),
        q(&STOLEN.join(" ")),
        q(KEY_SEAL),
    )
}

pub(super) fn head(place: &Place, root: bool) -> String {
    let start = if root { START.to_string() } else { START.replace("[ \"$(id -u)\" = 0 ] || exit 82\n", "") };
    format!("{start}{}{FIND}", set(place))
}

const OVERVIEW: &str = r#"
if [ "$(id -u)" = 0 ]; then say root yes; fi
say system "$(. "$etc/os-release" 2>/dev/null; echo "$PRETTY_NAME")"
v=$(version) || v=
say version "$v"
if [ -z "$v" ]; then say foreign "$(command -v trivy 2>/dev/null)"; fi
if [ -e "$state/installed" ]; then say ours yes; fi
case "$(uname -m)" in x86_64|aarch64|arm64) say installer "$manager";; esac
say database "$(made)"; if [ -s "$cache/db/trivy.db" ]; then say listed yes; fi
say memory "$(free_memory)"; say disk "$(free_disk)"
say cache "$(du -sm "$cache" 2>/dev/null | cut -f1)"
if has docker; then
  if boxes > "$w/boxes"; then say docker yes; else say unread containers; fi
  say containers "$(cut -d' ' -f1-3 "$w/boxes" | head -n 300)"
  lim 20 docker images --format '{{.Repository}}:{{.Tag}}' > "$w/images" 2>/dev/null || say unread images
  say images "$(grep -v '<none>' "$w/images" | sort -u | head -n 500)"
fi
say ignored "$(cat "$state/ignored" 2>/dev/null)"
for t in "$state"/targets/*; do
  [ -s "$t/last.json.gz" ] || continue
  printf 'scanned %s\n' "$( { basename "$t"; stat -c %Y "$t/last.json.gz"; cat "$t/about"; echo; head -c 20000 "$t/summary" 2>/dev/null; } | b64)"
done
exit 0
"#;

pub(super) fn overview(place: &Place) -> String {
    format!("{}{OVERVIEW}", head(place, false))
}

/// From the repository of its makers and nothing else. Its key has to be the one this program knows, and the
/// package manager checks with it the signature of what it installs.
const INSTALL: &str = r#"
site=https://aquasecurity.github.io/trivy-repo
rpmkey="$etc/pki/rpm-gpg/RPM-GPG-KEY-serversave-trivy"; repo="$etc/yum.repos.d/serversave-trivy.repo"
aptkey="$etc/apt/keyrings/serversave-trivy.asc"; list="$etc/apt/sources.list.d/serversave-trivy.list"; pin="$etc/apt/preferences.d/serversave-trivy"
trusted() { rpm -q gpg-pubkey --qf '%{VERSION}\n' 2>/dev/null | grep -Fqi 4fd9ca9f; }
undo() {
  rm -f "$rpmkey" "$repo" "$aptkey" "$list" "$pin" /var/lib/apt/lists/aquasecurity.github.io_trivy-repo_*
  rm -rf /var/cache/dnf/serversave-trivy-*
  if [ "$1" = key ]; then rpm -q gpg-pubkey --qf '%{NAME}-%{VERSION}-%{RELEASE}\n' 2>/dev/null | grep -Fi -- -4fd9ca9f- | while read -r k; do rpm -e "$k"; done; fi
}
a_() { apt-get -y -o DPkg::Lock::Timeout=300 -o Dir::Etc::sourcelist="$list" -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 "$@"; }
DEBIAN_FRONTEND=noninteractive; NEEDRESTART_MODE=l; export DEBIAN_FRONTEND NEEDRESTART_MODE
"#;

const ADD: &str = r#"
step where
now=$(version); if is_stolen "$now"; then exit 114; fi
if [ -n "$now" ]; then out version "$now"; out already; exit 0; fi
case "$manager:$(uname -m)" in dnf:x86_64|dnf:aarch64|apt:x86_64|apt:aarch64|apt:arm64) ;; *) exit 110;; esac
f=$(free_disk); if [ -n "$f" ] && [ "$f" -lt "$room" ]; then out room "$f" "$room"; exit 117; fi
step key
if has curl; then lim 90 curl -fsSL --proto '=https' --proto-redir '=https' --max-time 60 -o "$w/key" "$site/rpm/public.key"
elif has wget; then lim 90 wget -q -T 60 -O "$w/key" "$site/rpm/public.key"
elif [ -x /usr/lib/apt/apt-helper ]; then (cd "$w" && chmod 755 "$w" && lim 90 /usr/lib/apt/apt-helper download-file "$site/deb/public.key" "$w/key"); fi
[ -s "$w/key" ] || exit 111
[ "$(sha256sum < "$w/key" | cut -c1-64)" = "$seal" ] || exit 112
had=; if [ "$manager" = dnf ] && trusted; then had=1; fi
step add
umask 022
if [ "$manager" = dnf ]; then
  mkdir -p "${rpmkey%/*}" "${repo%/*}" && cat "$w/key" > "$rpmkey" && {
    echo '[serversave-trivy]'; echo 'name=Trivy (added by ServerSave)'; echo "baseurl=$site/rpm/releases/\$basearch/"
    echo 'enabled=1'; echo 'gpgcheck=1'; echo "gpgkey=file://$rpmkey"; echo 'skip_if_unavailable=1'
    printf 'excludepkgs='; for s in $stolen; do printf 'trivy-%s* ' "$s"; done; echo
  } > "$repo" || { undo; exit 113; }
else
  mkdir -p "${aptkey%/*}" "${pin%/*}" "${list%/*}" && cat "$w/key" > "$aptkey" && echo "deb [signed-by=$aptkey] $site/deb generic main" > "$list" &&
  for s in $stolen; do printf 'Package: trivy\nPin: version %s*\nPin-Priority: -1\n\n' "$s"; done > "$pin" || { undo; exit 113; }
fi
step install
if [ "$manager" = dnf ]; then dnf -y --disablerepo='*' --enablerepo=serversave-trivy install trivy
else a_ update && a_ --no-install-recommends install trivy; fi || { if [ -n "$had" ]; then undo; else undo key; fi; exit 113; }
now=$(version); if [ -z "$now" ]; then exit 113; fi
(umask 077; mkdir -p "$state" && if [ -n "$had" ]; then echo; else echo key; fi > "$state/installed")
if is_stolen "$now"; then exit 114; fi
out version "$now"
"#;

const REMOVE: &str = r#"
[ -e "$state/installed" ] || exit 115
step remove
if [ -n "$(version)" ]; then
  if [ "$manager" = dnf ]; then rpm -e trivy; else apt-get -y -o DPkg::Lock::Timeout=300 purge trivy; fi || exit 122
fi
step clean
undo "$(cat "$state/installed")"
rm -rf "$cache"; rm -f "$state/installed"
"#;

/// Trivy tells nobody that it was used, and gives way to everything else on the server: it is the last for
/// the processor and the disk, and the first to go when memory runs out.
const RUN: &str = r#"
TRIVY_DISABLE_TELEMETRY=true; TRIVY_SKIP_VERSION_CHECK=true; TMPDIR="$d/tmp"; export TRIVY_DISABLE_TELEMETRY TRIVY_SKIP_VERSION_CHECK TMPDIR
umask 077; rm -rf "$d/tmp"; mkdir -p "$d/tmp" "$cache"
trap 'rm -rf "$d/tmp" "$w"' EXIT
now=$(version); [ -n "$now" ] || exit 116
if is_stolen "$now"; then exit 114; fi
f=$(free_disk); need=$room; if [ -s "$cache/db/trivy.db" ]; then need=$((room/3)); fi
if [ -n "$f" ] && [ "$f" -lt "$need" ]; then out room "$f" "$need"; exit 117; fi
io=; if has ionice; then io='ionice -c 3'; fi
# In the foreground, so stopping the group stops Trivy too.
quiet() {
  t=$1; shift
  ( { echo 1000 > /proc/self/oom_score_adj; } 2>/dev/null; exec nice -n 19 $io timeout --foreground -k 20 "$t" "$trivy" "$@" --cache-dir "$cache" --no-progress )
}
step database
quiet 3000 image --download-db-only
c=$?
"#;

const SCAN: &str = r#"
if [ $c != 0 ]; then [ -s "$cache/db/trivy.db" ] || exit 120; old=$(made); old=${old:-?}; out old "$old"; old=",old=$old"; else old=; fi
m=$(free_memory); if [ -n "$m" ] && [ "$m" -lt 700 ]; then out tight "$m"; fi
set -- --scanners "$looked" --skip-db-update --list-all-pkgs=false --timeout 20m --parallel 2 --format json
# The list for programs of Java is ten times larger than the other one.
f=$(free_disk); if [ -n "$f" ] && [ "$f" -lt 6000 ] && [ "$kind" != system ]; then set -- "$@" --skip-files '**/*.jar' --skip-files '**/*.war' --skip-files '**/*.ear'; case ",$looked," in *,vuln,*) looked="$looked,nojava"; out nojava;; esac; fi
: > "$d/targets"
case $kind in
  running) has docker || exit 118
    boxes > "$d/boxes" || { [ -s "$d/boxes" ] || exit 124; out unseen; }
    awk '!seen[$4]++ { print $4, $2 }' "$d/boxes" > "$d/targets"; [ -s "$d/targets" ] || exit 118;;
  image) i=$(lim 20 docker image inspect --format '{{.Id}}' "$name") || { lim 10 docker version > /dev/null 2>&1 || exit 124; exit 123; }; echo "$i $name" > "$d/targets";;
  system) echo "- system" > "$d/targets";;
  folder) [ -d "$name" ] || exit 123; echo "- folder" > "$d/targets";;
esac
keep() {
  t="$state/targets/$(printf '%s\n%s' "$1" "$2" | sha256sum | cut -c1-24)"
  mkdir -p "$t" && gzip -c "$d/tmp/found.json" > "$t/new.gz" || { rm -f "$t/new.gz"; return 1; }
  if [ -s "$t/last.json.gz" ]; then mv "$t/last.json.gz" "$t/previous.json.gz"; mv "$t/looked" "$t/previous.looked"; fi
  printf '%s\n%s' "$1" "$2" > "$t/about"; echo "$looked$old" > "$t/looked"; rm -f "$t/summary"
  mv "$t/new.gz" "$t/last.json.gz" && out done "$(basename "$t")" "$2"
}
total=$(grep -c . "$d/targets"); n=0; good=0
while read -r id label; do
  n=$((n+1)); as=$kind; shown=$name
  case $kind in running|image) as=image; shown=$label;; system) shown=;; esac
  step scan "$n" "$total" "$kind" "$shown"
  rm -rf "$d/tmp"; mkdir -p "$d/tmp"; b=$(wc -c < "$d/log")
  case $as in
    image) i=${id#sha256:}; quiet 1500 image "$@" --image-src docker -o "$d/tmp/found.json" "$(printf %.20s "$i")";;
    system) quiet 1500 rootfs "$@" --pkg-types os --skip-dirs /proc --skip-dirs /sys --skip-dirs /dev --skip-dirs /run --skip-dirs /tmp --skip-dirs /var/tmp --skip-dirs /home --skip-dirs /root --skip-dirs /srv --skip-dirs /opt --skip-dirs /mnt --skip-dirs /media --skip-dirs /var/www --skip-dirs /var/lib/docker --skip-dirs /var/lib/containerd --skip-dirs /var/lib/containers --skip-dirs "$state" -o "$d/tmp/found.json" "$root";;
    folder) quiet 1500 fs "$@" -o "$d/tmp/found.json" "$name";;
  esac < /dev/null
  c=$?
  tail -c "+$((b+1))" "$d/log" > "$d/tmp/said"
  if [ $c = 0 ] && [ -s "$d/tmp/found.json" ]; then
    if [ "$(wc -c < "$d/tmp/found.json")" -gt 390000000 ]; then out failed "$shown" large
    elif keep "$as" "$shown"; then good=1; else out failed "$shown" disk; fi
  elif [ $c = 124 ] || grep -q 'deadline exceeded' "$d/tmp/said"; then out failed "$shown" time
  elif [ $c = 137 ]; then out failed "$shown" memory
  else out failed "$shown" other "$(grep -a FATAL "$d/tmp/said" | tail -n 1 | head -c 1500)"; fi
done < "$d/targets"
# What it remembers of the images already seen is only a help.
s=$(du -sm "$cache/fanal" 2>/dev/null | cut -f1); if [ "${s:-0}" -gt 300 ]; then rm -rf "$cache/fanal"; fi
[ $good = 1 ] || exit 121
"#;

fn looked(target: &Target, checks: &Checks) -> String {
    if *target == Target::System {
        return "vuln".into();
    }
    let all = [(checks.vulnerabilities, "vuln"), (checks.configuration, "misconfig"), (checks.secrets, "secret")];
    all.iter().filter(|a| a.0).map(|a| a.1).collect::<Vec<_>>().join(",")
}

pub(super) fn work(place: &Place, action: &Action) -> Plain<String> {
    let head = format!("{}{FIND}room={}; root={}\n", set(place), place.room, q(&place.root));
    Ok(match action {
        Action::Install => format!("{head}{INSTALL}{ADD}"),
        Action::Uninstall => format!("{head}{INSTALL}{REMOVE}"),
        Action::Database => format!("{head}{RUN}[ $c = 0 ] || exit 120\n"),
        Action::Scan { target, checks } => {
            let (kind, name) = match target {
                Target::Image { name } => ("image", checked(name)?),
                Target::Running => ("running", q("")),
                Target::System => ("system", q("")),
                Target::Folder { path } => ("folder", q(&crate::remote::checked(path)?)),
            };
            format!("{head}kind={kind}; name={name}; looked={}\n{RUN}{SCAN}", looked(target, checks))
        }
    })
}

pub(super) fn step(line: &[String]) -> Option<Said> {
    let get = |i: usize| line.get(i).map_or("", |s| s.as_str());
    Some(match get(0) {
        "where" => say("Looking at how this system installs programs", &[]),
        "key" => say("Checking the signing key of the makers of Trivy", &[]),
        "add" => say("Adding the official repository of Trivy", &[]),
        "install" => say("Installing Trivy. The system checks its signature.", &[]),
        "remove" => say("Removing Trivy", &[]),
        "clean" => say("Removing its repository, its key and its list of vulnerabilities", &[]),
        "database" => {
            say("Bringing the list of known vulnerabilities up to date. The first time takes a few minutes.", &[])
        }
        "scan" => match (get(3), get(2)) {
            ("system", _) => say("Looking at the packages of the system", &[]),
            (_, "1") => say("Looking at {0}", &[get(4)]),
            _ => say("Looking at {2} ({0} of {1})", &[get(1), get(2), get(4)]),
        },
        _ => return None,
    })
}

fn why(kind: &str, name: &str, detail: &str) -> Said {
    let name = if name.is_empty() { "—" } else { name };
    match kind {
        "time" => say("{0}: it took too long and was left", &[name]),
        "memory" => say("{0}: the server ran out of memory. Try again when it is less busy.", &[name]),
        "disk" => say("{0}: there is no room on the server to keep the result", &[name]),
        "large" => say("{0}: the result is too large", &[name]),
        _ => say("{0}: Trivy could not look at it. {1}", &[name, detail]),
    }
}

/// How it ended, in words. `found` is what the scans add up to.
pub(super) fn ending<A>(action: &Action, s: &Seen, found: &Counts, uncounted: usize, tell: &Teller<A>) -> Result<Said> {
    let one = |k: &str, i: usize| s.all(k).next().and_then(|v| v.get(i)).cloned().unwrap_or_default();
    let lines: Vec<&str> = s.log.lines().map(str::trim_end).filter(|l| !l.is_empty()).collect();
    let detail = lines[lines.len().saturating_sub(12)..].join("\n");
    let fault = |code, what| Err(Fault { code, what: Some(what), detail: detail.clone() });
    let plain = |what| Err(Fault::from(what));
    if s.stopped {
        return plain(say("It was stopped. The results that were already there stay.", &[]));
    }
    match s.code {
        Some(0) => {}
        Some(NO_PACKAGE) => return plain(say("The makers of Trivy publish no package for this system. ServerSave only installs it from there.", &[])),
        Some(NO_KEY) => return fault(Code::Remote, say("The server could not download the key of the makers of Trivy. Nothing was installed.", &[])),
        Some(OTHER_KEY) => return plain(say("The key that was downloaded is not the one of the makers of Trivy. Nothing was installed. If it repeats, look for a new version of ServerSave.", &[])),
        Some(NOT_INSTALLED) => return fault(Code::Remote, say("Trivy could not be installed. What was added for it was removed.", &[])),
        Some(IS_STOLEN) => return plain(say("This version of Trivy was published by an attacker to steal credentials, so ServerSave does not run it. Remove it, and change the passwords and keys that this server had.", &[])),
        Some(NOT_OURS) => return plain(say("ServerSave did not install this Trivy, so it does not remove it.", &[])),
        Some(NOT_REMOVED) => return fault(Code::Remote, say("The system could not remove Trivy", &[])),
        Some(MISSING) => return plain(say("Trivy is not installed on this server", &[])),
        Some(NO_ROOM) => return plain(say("There is not enough room on the disk: {0} MB free, and it needs {1} MB. Nothing was changed.", &[&one("room", 0), &one("room", 1)])),
        Some(NO_CONTAINERS) => return plain(say("No container is running on this server", &[])),
        Some(NO_DATABASE) => return fault(Code::Remote, say("The list of known vulnerabilities could not be downloaded", &[])),
        Some(NO_ANSWER) => return plain(say("Docker does not answer on this server, so its images could not be looked at", &[])),
        Some(NOT_THERE) => return plain(say("That is no longer on the server", &[])),
        Some(NOTHING) | None | Some(_) => {}
    }
    if !one("old", 0).is_empty() {
        tell.note(say(
            "The list of known vulnerabilities could not be updated. The one from {0} was used.",
            &[one("old", 0).get(..10).unwrap_or("?")],
        ));
    }
    if !one("tight", 0).is_empty() {
        tell.note(say(
            "The server has little free memory ({0} MB). If a scan fails, try again at another moment.",
            &[&one("tight", 0)],
        ));
    }
    if s.all("nojava").next().is_some() {
        tell.note(say("Programs of Java were left out, because their list needs 6 GB free on the disk.", &[]));
    }
    if s.all("unseen").next().is_some() {
        tell.note(say("Docker did not tell all the containers, so some may be missing here.", &[]));
    }
    if uncounted > 0 {
        tell.note(say("Some results could not be counted. Open them to see what they found.", &[]));
    }
    let whole = ["nojava", "failed", "unseen", "old"].iter().all(|k| s.all(k).next().is_none());
    for f in s.all("failed") {
        let get = |i: usize| f.get(i).map_or("", |s| s.as_str());
        tell.note(why(get(1), get(0), get(2)));
    }
    match s.code {
        Some(0) => {}
        Some(NOTHING) => return fault(Code::Remote, say("Nothing could be looked at", &[])),
        None => {
            return fault(
                Code::Remote,
                say("It was cut halfway, perhaps because the server restarted. Start it again.", &[]),
            )
        }
        Some(c) => return fault(Code::Remote, say("Trivy ended with code {0}", &[&c.to_string()])),
    }
    Ok(match action {
        Action::Install if s.all("already").next().is_some() => {
            say("Trivy {0} was already installed", &[&one("version", 0)])
        }
        Action::Install => say("Trivy {0} is installed", &[&one("version", 0)]),
        Action::Uninstall => say("Trivy was removed. The results of the scans stay.", &[]),
        Action::Database => say("The list of known vulnerabilities is up to date", &[]),
        Action::Scan { .. } if found.total() == 0 && uncounted > 0 => {
            say("It ended, but what it found could not be counted", &[])
        }
        Action::Scan { .. } if found.total() == 0 && !(whole && found.whole) => {
            say("Nothing was found in what could be looked at. Open the result to see what was left out.", &[])
        }
        Action::Scan { .. } if found.total() == 0 => say("Nothing was found", &[]),
        Action::Scan { .. } => say(
            "{0} findings: {1} critical and {2} high. {3} of them already have a fix.",
            &[&found.total(), &found.critical, &found.high, &found.fixable]
                .map(|n| n.to_string())
                .each_ref()
                .map(|s| s.as_str()),
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: Checks = Checks { vulnerabilities: true, configuration: true, secrets: true };

    #[test]
    fn a_scan_carries_only_what_was_chosen() {
        let place = Place::default();
        let make = |target, checks| work(&place, &Action::Scan { target, checks }).unwrap();
        assert!(make(Target::System, ALL).contains("kind=system; name=''; looked=vuln\n"));
        let folder = make(Target::Folder { path: "/opt/it's $(reboot)".into() }, Checks { secrets: false, ..ALL });
        assert!(folder.contains(r"name='/opt/it'\''s $(reboot)'; looked=vuln,misconfig"), "{folder}");
        assert!(work(&place, &Action::Scan { target: Target::Image { name: "-x".into() }, checks: ALL }).is_err());
    }

    #[test]
    fn it_is_only_installed_with_its_signature_checked() {
        let s = work(&Place::default(), &Action::Install).unwrap();
        assert!(s.contains("gpgcheck=1") && s.contains("signed-by=$aptkey") && s.contains(KEY_SEAL));
        for bad in
            ["--nogpgcheck", "gpgcheck=0", "trusted=yes", "allow-unauthenticated", "| sh", "| bash", "install.sh"]
        {
            assert!(!s.contains(bad), "{bad}");
        }
    }
}
