//! Network profiles, `tunnels/<name>.toml`: the way to a target through SSH hops, a proxy, AWS
//! SSM or a Kubernetes cluster.
//!
//! The format holds every field of every product. One that does not speak a way (`[ssm]`,
//! `[kubernetes]`) still reads the profile, and refuses it where it would be used.
//!
//! **To open a route, take its way from [`ProfileFile::way_to_open`]**: it refuses a profile that
//! needs a program to run first (`[before]`, [`crate::before`]). To show, check or edit one there
//! is [`ProfileFile::way_as_written`].

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use toml_edit::DocumentMut;

use crate::FileOf;
use crate::atomic::NewFileMode;
use crate::before::{BeforeNotRun, BeforeProblem, ProfileBefore};
use crate::edit::{self, SaveError};
use crate::problem::{FileProblem, ProblemKind, check_version};
use crate::reference::{SecretReference, shown_reference};

/// The directory of `.spelaion/`, and of the personal folder, that holds the network profiles.
pub const TUNNELS_DIR: &str = "tunnels";

/// Longest keep-alive interval (a day), in seconds.
pub const MAX_KEEPALIVE_INTERVAL: u32 = 86_400;
/// Most unanswered keep-alives.
pub const MAX_KEEPALIVE_COUNT: u32 = 1_000;
/// Longest connect timeout (ten minutes), in seconds.
pub const MAX_CONNECT_TIMEOUT: u32 = 600;

/// A network profile: SSH hops, after a proxy or an AWS SSM session, or one of those alone; or a
/// Kubernetes cluster. A program may run before its route opens, or be all there is: it prepares a
/// direct route.
// The way is private, so that whoever opens a route meets `[before]`: the test that this does not
// compile is `ProfileFile::way_to_open`'s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProfileFile {
    pub schema_version: u32,
    /// Seconds between keep-alives; 15 when absent, 0 sends none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive_interval: Option<u32>,
    /// Unanswered keep-alives before the route is down; 3 when absent, 0 never gives up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive_count: Option<u32>,
    /// Seconds each hop may take to answer; 15 when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proxy: Option<ProfileProxy>,
    /// An AWS SSM session leads to the first hop or, with no hops, to the target itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ssm: Option<ProfileSsm>,
    /// `kubectl port-forward` through a cluster: with no hops, proxy or session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kubernetes: Option<ProfileKubernetes>,
    /// A program run before the route opens, and waited for: **a program the file names**
    /// ([`ProfileFile::programs`]). It may stand alone: it prepares a direct route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<ProfileBefore>,
    /// Hops in order; the last one is the one that reaches the target. None with a proxy or
    /// a session that reaches it alone, with Kubernetes, or with only a `[before]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    hops: Vec<ProfileHop>,
}

/// What a profile leads through. All of it empty is a direct route, which only a profile with a
/// `[before]` has.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProfileWay {
    pub proxy: Option<ProfileProxy>,
    pub ssm: Option<ProfileSsm>,
    pub kubernetes: Option<ProfileKubernetes>,
    pub hops: Vec<ProfileHop>,
}

/// The proxy a route starts with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProfileProxy {
    #[serde(rename = "type")]
    pub kind: ProfileProxyKind,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Only with `user`, and never for `socks4`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<PasswordRef>,
}

/// A proxy's protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ProfileProxyKind {
    /// The proxy resolves the target's name.
    Socks5,
    /// SOCKS4 for an IPv4 target, SOCKS4a for a name: no password, no IPv6 target.
    Socks4,
    /// `CONNECT`.
    Http,
}

/// AWS SSM Session Manager's port forwarding through a managed node. It holds no secret: the AWS
/// CLI uses the person's own credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProfileSsm {
    /// The managed node: an instance (`i-…`), on-premises (`mi-…`) or an ECS target.
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// The AWS CLI executable: **a program the file names** ([`ProfileFile::programs`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws: Option<String>,
}

/// A Kubernetes network profile. Its resource may be left to each connection.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProfileKubernetes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// `svc/<name>`, `pod/<name>` or `deployment/<name>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// A kubeconfig instead of the default one. It may name a credential plugin, which `kubectl`
    /// runs: **a program the file names** ([`ProfileFile::programs`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubeconfig: Option<String>,
    /// The `kubectl` executable: **a program the file names** ([`ProfileFile::programs`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubectl: Option<String>,
}

/// An SSH server on the way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProfileHop {
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub user: String,
    /// `["agent"]` when absent; always written.
    #[serde(default = "default_auth")]
    pub auth: Vec<AuthMethod>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<PasswordRef>,
    /// An external command as the way to this hop (`%h`, `%p`): **a program the file
    /// names** ([`ProfileFile::programs`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

/// A way to authenticate at a hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum AuthMethod {
    Agent,
    Key,
    Password,
    KeyboardInteractive,
}

/// `password = { secret = "<reference>" }`: where a password is, never the password. The
/// reference is kept as written; what it names is read when connecting.
///
/// A password written as text is refused with a message that does not repeat it. One written in
/// place of the reference loads, as any text does, and cannot be used; its `{:?}` and its
/// snapshot ([`crate::trust::snapshot_of`]) hide it.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "toml::Value")]
#[schemars(!try_from, deny_unknown_fields)]
pub struct PasswordRef {
    /// `keychain`, `keychain:<name>`, `prompt`, `env:<VAR>`, `op://…` or `cmd:<command>`.
    pub secret: String,
}

impl PasswordRef {
    pub fn new(secret: impl Into<String>) -> Self {
        Self {
            secret: secret.into(),
        }
    }
}

/// The reference if it is one, never other text: it may be a password written by mistake.
impl fmt::Debug for PasswordRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordRef")
            .field("secret", &shown_reference(&self.secret))
            .finish()
    }
}

impl TryFrom<toml::Value> for PasswordRef {
    type Error = &'static str;

    /// Every message here is fixed text: none repeats what was written, which may be a
    /// password.
    fn try_from(value: toml::Value) -> Result<Self, Self::Error> {
        const HOW: &str = "write `password = { secret = \"keychain\" }`, or another reference";
        let toml::Value::Table(table) = value else {
            return Err("a password is never written in a file: write where it is, \
                 `password = { secret = \"keychain\" }` (or `prompt`, `env:<VAR>`, …)");
        };
        let mut secret = None;
        for (key, value) in table {
            match (key.as_str(), value) {
                ("secret", toml::Value::String(reference)) => secret = Some(reference),
                ("secret", _) => {
                    return Err("`secret` is the reference's text: write it in quotes");
                }
                _ => {
                    return Err("`password` holds only `secret`: write it as `{ secret = \"…\" }`");
                }
            }
        }
        match secret {
            Some(secret) => Ok(Self { secret }),
            None => Err(HOW),
        }
    }
}

impl ProfileFile {
    /// A profile that leads through `way`, with every setting left out.
    pub fn new(way: ProfileWay) -> Self {
        let ProfileWay {
            proxy,
            ssm,
            kubernetes,
            hops,
        } = way;
        Self {
            schema_version: crate::SCHEMA_VERSION,
            keepalive_interval: None,
            keepalive_count: None,
            connect_timeout: None,
            proxy,
            ssm,
            kubernetes,
            before: None,
            hops,
        }
    }

    /// The way to open this profile's route through. **The only one to open it with**: a profile
    /// that needs a program to run first is refused, since nothing here runs it, and its route is
    /// never opened as if it did not say so.
    ///
    /// Its fields are not read past this:
    /// ```compile_fail,E0616
    /// # let text = "schema_version = 1\n[[hops]]\nhost = \"h\"\nuser = \"u\"\n";
    /// # let file = std::path::Path::new("x.toml");
    /// let profile = spelaion_files::profiles::parse_profile(file, text).unwrap();
    /// let hops = profile.hops;
    /// ```
    /// ```
    /// # let text = "schema_version = 1\n[[hops]]\nhost = \"h\"\nuser = \"u\"\n";
    /// # let file = std::path::Path::new("x.toml");
    /// let profile = spelaion_files::profiles::parse_profile(file, text).unwrap();
    /// let hops = profile.way_to_open().unwrap().hops;
    /// ```
    pub fn way_to_open(&self) -> Result<ProfileWay, BeforeNotRun> {
        match &self.before {
            Some(before) => Err(BeforeNotRun {
                program: before.program.clone(),
            }),
            None => Ok(self.way_as_written()),
        }
    }

    /// The way as the file writes it, to be shown, checked or edited. **Never to open a route**: it
    /// does not say whether a program has to run first ([`ProfileFile::way_to_open`] does).
    pub fn way_as_written(&self) -> ProfileWay {
        ProfileWay {
            proxy: self.proxy.clone(),
            ssm: self.ssm.clone(),
            kubernetes: self.kubernetes.clone(),
            hops: self.hops.clone(),
        }
    }

    /// Leads through `way` from now on. The rest of the profile stays, its `[before]` too.
    pub fn set_way(&mut self, way: ProfileWay) {
        let ProfileWay {
            proxy,
            ssm,
            kubernetes,
            hops,
        } = way;
        self.proxy = proxy;
        self.ssm = ssm;
        self.kubernetes = kubernetes;
        self.hops = hops;
    }

    /// The fields of this profile that name a program to run, as its file writes them
    /// (`before.program`; `hops.1.command`, counted from 1; `ssm.aws`; `kubernetes.kubectl`;
    /// `kubernetes.kubeconfig`, whose credential plugins run; and each password that is an
    /// `op://` or a `cmd:`). For a team folder, a product either refuses the profile
    /// when there is one, or asks before the first use: whoever can push to the repository
    /// chose the program.
    pub fn programs(&self) -> Vec<String> {
        let mut found = Vec::new();
        if self.before.is_some() {
            found.push("before.program".to_owned());
        }
        let runs = |password: &Option<PasswordRef>| {
            password
                .as_ref()
                .and_then(|password| password.secret.parse::<SecretReference>().ok())
                .is_some_and(|reference| reference.runs_a_program())
        };
        if self.proxy.as_ref().is_some_and(|p| runs(&p.password)) {
            found.push("proxy.password".to_owned());
        }
        if self.ssm.as_ref().is_some_and(|ssm| ssm.aws.is_some()) {
            found.push("ssm.aws".to_owned());
        }
        if self
            .kubernetes
            .as_ref()
            .is_some_and(|kubernetes| kubernetes.kubectl.is_some())
        {
            found.push("kubernetes.kubectl".to_owned());
        }
        if self
            .kubernetes
            .as_ref()
            .is_some_and(|kubernetes| kubernetes.kubeconfig.is_some())
        {
            found.push("kubernetes.kubeconfig".to_owned());
        }
        for (index, hop) in self.hops.iter().enumerate() {
            let number = index + 1;
            if hop.command.is_some() {
                found.push(format!("hops.{number}.command"));
            }
            if runs(&hop.password) {
                found.push(format!("hops.{number}.password"));
            }
        }
        found
    }
}

fn default_auth() -> Vec<AuthMethod> {
    vec![AuthMethod::Agent]
}

/// Reads a profile's text and checks it. `file` only names it in the problem. A password written
/// as text is refused without being repeated.
pub fn parse_profile(file: &Path, text: &str) -> Result<ProfileFile, FileProblem> {
    check_version(file, text)?;
    let profile: ProfileFile =
        toml::from_str(text).map_err(|error| FileProblem::from_toml(file, text, &error))?;
    check(file, &profile)?;
    Ok(profile)
}

fn check(file: &Path, profile: &ProfileFile) -> Result<(), FileProblem> {
    validate(profile)
        .map_err(|problem| FileProblem::new(file, ProblemKind::Invalid, problem.to_string()))
}

/// What no product accepts in a profile. What one of them cannot use is that product's to refuse.
fn validate(profile: &ProfileFile) -> Result<(), ProfileProblem> {
    if let Some(before) = &profile.before {
        before.check()?;
    }
    if let Some(kubernetes) = &profile.kubernetes {
        if !profile.hops.is_empty() || profile.proxy.is_some() || profile.ssm.is_some() {
            return Err(ProfileProblem::KubernetesWithOthers);
        }
        if profile.keepalive_interval.is_some()
            || profile.keepalive_count.is_some()
            || profile.connect_timeout.is_some()
        {
            return Err(ProfileProblem::KubernetesSshSettings);
        }
        for (name, value) in [
            (ProfileValue::KubernetesContext, &kubernetes.context),
            (ProfileValue::KubernetesNamespace, &kubernetes.namespace),
            (ProfileValue::KubernetesResource, &kubernetes.resource),
            (ProfileValue::KubernetesKubeconfig, &kubernetes.kubeconfig),
            (ProfileValue::KubernetesKubectl, &kubernetes.kubectl),
        ] {
            check_plain(name, value.as_ref())?;
        }
        if let Some(resource) = &kubernetes.resource
            && !valid_resource(resource)
        {
            return Err(ProfileProblem::KubernetesResource);
        }
        return Ok(());
    }
    if profile.hops.is_empty()
        && profile.proxy.is_none()
        && profile.ssm.is_none()
        && profile.before.is_none()
    {
        return Err(ProfileProblem::NoWay);
    }
    if let Some(ssm) = &profile.ssm {
        if profile.proxy.is_some() {
            return Err(ProfileProblem::SsmAndProxy);
        }
        if profile
            .hops
            .first()
            .is_some_and(|hop| hop.command.is_some())
        {
            return Err(ProfileProblem::CommandAndSsm);
        }
        if ssm.target.trim().is_empty() {
            return Err(ProfileProblem::SsmNoTarget);
        }
        for (name, value) in [
            (ProfileValue::SsmTarget, Some(&ssm.target)),
            (ProfileValue::SsmRegion, ssm.region.as_ref()),
            (ProfileValue::SsmProfile, ssm.profile.as_ref()),
            (ProfileValue::SsmAws, ssm.aws.as_ref()),
        ] {
            check_plain(name, value)?;
        }
    }
    if let Some(proxy) = &profile.proxy {
        if proxy.host.trim().is_empty() {
            return Err(ProfileProblem::ProxyNoHost);
        }
        if proxy.port == 0 {
            return Err(ProfileProblem::ProxyPort);
        }
        if proxy.password.is_some() && proxy.user.is_none() {
            return Err(ProfileProblem::ProxyPasswordWithoutUser);
        }
        if proxy.kind == ProfileProxyKind::Socks4 && proxy.password.is_some() {
            return Err(ProfileProblem::Socks4Password);
        }
        if profile
            .hops
            .first()
            .is_some_and(|hop| hop.command.is_some())
        {
            return Err(ProfileProblem::CommandAndProxy);
        }
    }
    if profile
        .keepalive_interval
        .is_some_and(|seconds| seconds > MAX_KEEPALIVE_INTERVAL)
    {
        return Err(ProfileProblem::KeepaliveInterval {
            max: MAX_KEEPALIVE_INTERVAL,
        });
    }
    if profile
        .keepalive_count
        .is_some_and(|count| count > MAX_KEEPALIVE_COUNT)
    {
        return Err(ProfileProblem::KeepaliveCount {
            max: MAX_KEEPALIVE_COUNT,
        });
    }
    if profile
        .connect_timeout
        .is_some_and(|seconds| seconds == 0 || seconds > MAX_CONNECT_TIMEOUT)
    {
        return Err(ProfileProblem::ConnectTimeout {
            max: MAX_CONNECT_TIMEOUT,
        });
    }
    Ok(())
}

/// A value that, when given, is not empty and has no character that hides text
/// ([`crate::is_hidden_char`]).
fn check_plain(name: ProfileValue, value: Option<&String>) -> Result<(), ProfileProblem> {
    let Some(value) = value else {
        return Ok(());
    };
    if value.trim().is_empty() {
        return Err(ProfileProblem::Empty { value: name });
    }
    if value.chars().any(crate::is_hidden_char) {
        return Err(ProfileProblem::HiddenCharacters { value: name });
    }
    Ok(())
}

/// `svc/<name>`, `pod/<name>` or `deployment/<name>`, and kubectl's other spellings.
fn valid_resource(resource: &str) -> bool {
    let Some((kind, name)) = resource.trim().split_once('/') else {
        return false;
    };
    let known = [
        "svc",
        "service",
        "services",
        "pod",
        "pods",
        "po",
        "deployment",
        "deployments",
        "deploy",
    ]
    .contains(&kind.to_ascii_lowercase().as_str());
    known
        && !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
}

/// A value of a network profile that is checked as plain text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProfileValue {
    KubernetesContext,
    KubernetesNamespace,
    KubernetesResource,
    KubernetesKubeconfig,
    KubernetesKubectl,
    SsmTarget,
    SsmRegion,
    SsmProfile,
    SsmAws,
}

impl fmt::Display for ProfileValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ProfileValue::KubernetesContext => "kubernetes.context",
            ProfileValue::KubernetesNamespace => "kubernetes.namespace",
            ProfileValue::KubernetesResource => "kubernetes.resource",
            ProfileValue::KubernetesKubeconfig => "kubernetes.kubeconfig",
            ProfileValue::KubernetesKubectl => "kubernetes.kubectl",
            ProfileValue::SsmTarget => "ssm.target",
            ProfileValue::SsmRegion => "ssm.region",
            ProfileValue::SsmProfile => "ssm.profile",
            ProfileValue::SsmAws => "ssm.aws",
        })
    }
}

/// Why a network profile is not valid in any product.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
pub enum ProfileProblem {
    #[error(
        "a Kubernetes profile reaches its target through kubectl: it has no [[hops]], [proxy] or \
         [ssm]"
    )]
    KubernetesWithOthers,
    #[error(
        "keepalive_interval, keepalive_count and connect_timeout are SSH settings: a Kubernetes \
         profile has none"
    )]
    KubernetesSshSettings,
    #[error("kubernetes.resource must be svc/<name>, pod/<name> or deployment/<name>")]
    KubernetesResource,
    #[error("{value} is empty: leave it out instead")]
    Empty { value: ProfileValue },
    #[error("{value} has hidden characters")]
    HiddenCharacters { value: ProfileValue },
    #[error(
        "a network profile needs at least one hop in [[hops]], a [proxy], [ssm], [kubernetes] or \
         [before]"
    )]
    NoWay,
    #[error("AWS SSM and a [proxy] cannot both lead to the first hop: keep one")]
    SsmAndProxy,
    #[error("the first hop's command already is the way to it: it cannot go through AWS SSM too")]
    CommandAndSsm,
    #[error("ssm.target needs the managed node (i-…, mi-… or an ECS target)")]
    SsmNoTarget,
    #[error("the proxy needs a host")]
    ProxyNoHost,
    #[error("the proxy's port must be from 1 to 65535")]
    ProxyPort,
    #[error("the proxy's password goes with a user: add `user` or remove `password`")]
    ProxyPasswordWithoutUser,
    #[error(
        "a SOCKS4 proxy has no password, only a user id: remove the proxy's `password` or use \
         `type = \"socks5\"`"
    )]
    Socks4Password,
    #[error("the first hop's command already is the way to it: it cannot go through the proxy too")]
    CommandAndProxy,
    #[error("keepalive_interval is in seconds, at most {max} (0 turns keep-alives off)")]
    KeepaliveInterval { max: u32 },
    #[error("keepalive_count is at most {max} (0 never gives up)")]
    KeepaliveCount { max: u32 },
    #[error("connect_timeout is in seconds, from 1 to {max}")]
    ConnectTimeout { max: u32 },
    /// Its `[before]`.
    #[error(transparent)]
    Before(#[from] BeforeProblem),
}

/// A profile file found under a layer's `tunnels/`, read or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundProfile {
    /// Its path under `tunnels/` without the extension, with `/` between folders.
    pub name: String,
    pub file: PathBuf,
    pub state: Result<ProfileFile, FileProblem>,
}

/// Every `*.toml` under `tunnels` (folders whose name starts with `.` aside), read, sorted by name; and what could
/// not be read. A layer with no `tunnels/` has none.
pub fn find_profiles(tunnels: &Path) -> (Vec<FoundProfile>, Vec<FileProblem>) {
    let mut found = Vec::new();
    let mut problems = Vec::new();
    if fs::symlink_metadata(tunnels).is_ok() {
        walk(tunnels, "", &mut found, &mut problems);
    }
    found.sort_by(|a, b| a.name.cmp(&b.name));
    (found, problems)
}

fn walk(dir: &Path, prefix: &str, found: &mut Vec<FoundProfile>, problems: &mut Vec<FileProblem>) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) => {
            problems.push(FileProblem::folder_unreadable(dir, &error));
            return;
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            problems.push(FileProblem::name_not_text(&path));
            continue;
        };
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            if !name.starts_with('.') {
                walk(&path, &format!("{prefix}{name}/"), found, problems);
            }
            continue;
        }
        let Some(stem) = name.strip_suffix(".toml") else {
            continue;
        };
        let state = fs::read_to_string(&path)
            .map_err(|error| FileProblem::unreadable(&path, &error))
            .and_then(|text| parse_profile(&path, &text));
        found.push(FoundProfile {
            name: format!("{prefix}{stem}"),
            file: path,
            state,
        });
    }
}

/// Saves `profile` in `file`. A file that is there keeps its comments, its order and every value
/// that did not change; one that does not load is never rewritten.
///
/// The name is the caller's to check: here `file` is written wherever it is.
pub fn save_profile(file: &Path, profile: &ProfileFile, of: FileOf) -> Result<(), SaveError> {
    crate::problem::check_version_number(file, profile.schema_version)
        .and_then(|()| check(file, profile))
        .map_err(SaveError::Invalid)?;
    let not_written = |detail: String| SaveError::WouldNotReadBack {
        file: file.to_path_buf(),
        detail,
    };
    let mut fresh: DocumentMut = toml::to_string(profile)
        .map_err(|error| not_written(error.to_string()))?
        .parse()
        .map_err(|error: toml_edit::TomlError| not_written(error.message().to_owned()))?;
    // `[proxy]` and each `[[hops]]` stay tables; what is inside them (a password reference) is
    // written inline: `password = { secret = "…" }`.
    let root = fresh.as_table_mut();
    for name in ["proxy", "ssm", "kubernetes", "before"] {
        if let Some(table) = root.get_mut(name).and_then(|item| item.as_table_mut()) {
            edit::inline_below(table, &[]);
        }
    }
    if let Some(hops) = root
        .get_mut("hops")
        .and_then(|item| item.as_array_of_tables_mut())
    {
        for hop in hops.iter_mut() {
            edit::inline_below(hop, &[]);
        }
    }
    let new_file = match of {
        FileOf::Person => NewFileMode::OwnerOnly,
        FileOf::Team => NewFileMode::Default,
    };
    edit::save(file, profile, &fresh, new_file, |text| {
        parse_profile(file, text)
    })
}
