use std::collections::{BTreeMap, BTreeSet};

const DETERMINISTIC_TARGET_KEYS: &[&str] = &[
    "target_os",
    "target_family",
    "target_arch",
    "target_env",
    "target_abi",
    "target_endian",
    "target_pointer_width",
    "target_vendor",
    "target_has_atomic",
    "target_has_atomic_primitive_alignment",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CfgEval {
    True,
    False,
    Unknown,
}

impl CfgEval {
    pub const fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }

    pub const fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }

    pub const fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            _ => Self::Unknown,
        }
    }

    pub fn all(iter: impl IntoIterator<Item = Self>) -> Self {
        let mut acc = Self::True;
        for item in iter {
            acc = acc.and(item);
            if matches!(acc, Self::False) {
                return Self::False;
            }
        }
        acc
    }

    pub fn any(iter: impl IntoIterator<Item = Self>) -> Self {
        let mut acc = Self::False;
        for item in iter {
            acc = acc.or(item);
            if matches!(acc, Self::True) {
                return Self::True;
            }
        }
        acc
    }

    pub const fn is_definitely_inactive(self) -> bool {
        matches!(self, Self::False)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostCfg {
    flags: BTreeSet<String>,
    key_values: BTreeMap<String, BTreeSet<String>>,
    active_features: Option<BTreeSet<String>>,
}

impl HostCfg {
    pub fn from_parts(
        flags: BTreeSet<String>,
        key_values: BTreeMap<String, BTreeSet<String>>,
    ) -> Self {
        Self {
            flags,
            key_values,
            active_features: None,
        }
    }

    pub fn with_active_features(mut self, active_features: BTreeSet<String>) -> Self {
        self.active_features = Some(active_features);
        self
    }

    pub fn active_features(&self) -> Option<&BTreeSet<String>> {
        self.active_features.as_ref()
    }

    pub fn flags(&self) -> &BTreeSet<String> {
        &self.flags
    }

    pub fn key_values(&self) -> &BTreeMap<String, BTreeSet<String>> {
        &self.key_values
    }

    pub fn is_empty(&self) -> bool {
        self.flags.is_empty() && self.key_values.is_empty() && self.active_features.is_none()
    }

    pub fn parse_rustc_print_cfg(output: &str) -> Self {
        let mut flags = BTreeSet::new();
        let mut key_values: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for raw_line in output.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            if let Some((raw_key, raw_val)) = line.split_once('=') {
                let key = raw_key.trim();
                let val_trimmed = raw_val.trim();
                if key.is_empty() {
                    continue;
                }
                if let Some(unquoted) = val_trimmed
                    .strip_prefix('"')
                    .and_then(|rest| rest.strip_suffix('"'))
                {
                    key_values
                        .entry(key.to_owned())
                        .or_default()
                        .insert(unquoted.to_owned());
                }
            } else {
                flags.insert(line.to_owned());
            }
        }

        Self {
            flags,
            key_values,
            active_features: None,
        }
    }

    pub fn current_process() -> Self {
        let mut flags = BTreeSet::new();
        let mut key_values: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        let mut insert_kv = |key: &str, val: &str| {
            key_values
                .entry(key.to_owned())
                .or_default()
                .insert(val.to_owned());
        };

        insert_kv("target_os", std::env::consts::OS);
        insert_kv("target_arch", std::env::consts::ARCH);
        if !std::env::consts::FAMILY.is_empty() {
            insert_kv("target_family", std::env::consts::FAMILY);
        }

        #[cfg(unix)]
        {
            flags.insert("unix".to_owned());
            insert_kv("target_family", "unix");
        }
        #[cfg(windows)]
        {
            flags.insert("windows".to_owned());
            insert_kv("target_family", "windows");
        }

        #[cfg(target_endian = "little")]
        insert_kv("target_endian", "little");
        #[cfg(target_endian = "big")]
        insert_kv("target_endian", "big");

        #[cfg(target_pointer_width = "16")]
        insert_kv("target_pointer_width", "16");
        #[cfg(target_pointer_width = "32")]
        insert_kv("target_pointer_width", "32");
        #[cfg(target_pointer_width = "64")]
        insert_kv("target_pointer_width", "64");

        #[cfg(target_env = "gnu")]
        insert_kv("target_env", "gnu");
        #[cfg(target_env = "musl")]
        insert_kv("target_env", "musl");
        #[cfg(target_env = "msvc")]
        insert_kv("target_env", "msvc");
        #[cfg(target_env = "")]
        insert_kv("target_env", "");
        #[cfg(target_env = "ohos")]
        insert_kv("target_env", "ohos");
        #[cfg(target_env = "sgx")]
        insert_kv("target_env", "sgx");
        #[cfg(target_env = "uclibc")]
        insert_kv("target_env", "uclibc");

        #[cfg(target_vendor = "unknown")]
        insert_kv("target_vendor", "unknown");
        #[cfg(target_vendor = "apple")]
        insert_kv("target_vendor", "apple");
        #[cfg(target_vendor = "pc")]
        insert_kv("target_vendor", "pc");

        #[cfg(target_has_atomic = "8")]
        insert_kv("target_has_atomic", "8");
        #[cfg(target_has_atomic = "16")]
        insert_kv("target_has_atomic", "16");
        #[cfg(target_has_atomic = "32")]
        insert_kv("target_has_atomic", "32");
        #[cfg(target_has_atomic = "64")]
        insert_kv("target_has_atomic", "64");
        #[cfg(target_has_atomic = "128")]
        insert_kv("target_has_atomic", "128");
        #[cfg(target_has_atomic = "ptr")]
        insert_kv("target_has_atomic", "ptr");

        Self {
            flags,
            key_values,
            active_features: None,
        }
    }

    pub fn eval_flag(&self, name: &str) -> CfgEval {
        match name {
            "unix" | "windows" => {
                if self.flags.contains(name) {
                    return CfgEval::True;
                }
                if let Some(families) = self.key_values.get("target_family") {
                    if families.contains(name) {
                        CfgEval::True
                    } else {
                        CfgEval::False
                    }
                } else if self.flags.contains("unix") || self.flags.contains("windows") {
                    CfgEval::False
                } else {
                    CfgEval::Unknown
                }
            }
            // Dynamic, profile-dependent, test-harness, or custom flags always fail open.
            _ => CfgEval::Unknown,
        }
    }

    pub fn eval_key_value(&self, key: &str, value: &str) -> CfgEval {
        if key == "feature" {
            return match self.active_features.as_ref() {
                Some(features) if features.contains(value) => CfgEval::True,
                Some(_) => CfgEval::False,
                None => CfgEval::Unknown,
            };
        }
        if key == "target_feature" {
            return match self.key_values.get("target_feature") {
                Some(vals) if vals.contains(value) => CfgEval::True,
                _ => CfgEval::Unknown,
            };
        }
        if !DETERMINISTIC_TARGET_KEYS.contains(&key) {
            return CfgEval::Unknown;
        }
        match self.key_values.get(key) {
            Some(vals) if vals.contains(value) => CfgEval::True,
            Some(_) => CfgEval::False,
            None => CfgEval::Unknown,
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{CfgEval, HostCfg};

    const LINUX_CFG_SAMPLE: &str = "\
debug_assertions
panic=\"unwind\"
target_abi=\"\"
target_arch=\"x86_64\"
target_endian=\"little\"
target_env=\"gnu\"
target_family=\"unix\"
target_feature=\"fxsr\"
target_feature=\"sse\"
target_feature=\"sse2\"
target_has_atomic=\"16\"
target_has_atomic=\"32\"
target_has_atomic=\"64\"
target_has_atomic=\"8\"
target_has_atomic=\"ptr\"
target_has_atomic_primitive_alignment=\"64\"
target_os=\"linux\"
target_pointer_width=\"64\"
target_vendor=\"unknown\"
unix
";

    const WINDOWS_CFG_SAMPLE: &str = "\
debug_assertions
panic=\"unwind\"
target_abi=\"\"
target_arch=\"x86_64\"
target_endian=\"little\"
target_env=\"msvc\"
target_family=\"windows\"
target_os=\"windows\"
target_pointer_width=\"64\"
target_vendor=\"pc\"
windows
";

    const MACOS_CFG_SAMPLE: &str = "\
target_abi=\"\"
target_arch=\"aarch64\"
target_endian=\"little\"
target_env=\"\"
target_family=\"unix\"
target_os=\"macos\"
target_pointer_width=\"64\"
target_vendor=\"apple\"
unix
";

    #[test]
    fn kleene_truth_tables_for_not_and_or_all_any() {
        assert_eq!(CfgEval::True.not(), CfgEval::False);
        assert_eq!(CfgEval::False.not(), CfgEval::True);
        assert_eq!(CfgEval::Unknown.not(), CfgEval::Unknown);

        assert!(!CfgEval::True.is_definitely_inactive());
        assert!(CfgEval::False.is_definitely_inactive());
        assert!(!CfgEval::Unknown.is_definitely_inactive());

        assert_eq!(CfgEval::all([]), CfgEval::True);
        assert_eq!(CfgEval::all([CfgEval::True, CfgEval::True]), CfgEval::True);
        assert_eq!(
            CfgEval::all([CfgEval::True, CfgEval::Unknown]),
            CfgEval::Unknown
        );
        assert_eq!(
            CfgEval::all([CfgEval::Unknown, CfgEval::False]),
            CfgEval::False
        );
        assert_eq!(
            CfgEval::all([CfgEval::False, CfgEval::Unknown]),
            CfgEval::False
        );

        assert_eq!(CfgEval::any([]), CfgEval::False);
        assert_eq!(
            CfgEval::any([CfgEval::False, CfgEval::False]),
            CfgEval::False
        );
        assert_eq!(
            CfgEval::any([CfgEval::False, CfgEval::Unknown]),
            CfgEval::Unknown
        );
        assert_eq!(
            CfgEval::any([CfgEval::Unknown, CfgEval::True]),
            CfgEval::True
        );
        assert_eq!(
            CfgEval::any([CfgEval::True, CfgEval::Unknown]),
            CfgEval::True
        );
    }

    #[test]
    fn parse_rustc_print_cfg_and_evaluate_predicates_across_platforms() {
        let linux = HostCfg::parse_rustc_print_cfg(LINUX_CFG_SAMPLE);
        assert!(!linux.is_empty());
        assert!(linux.flags().contains("unix"));
        assert!(linux.flags().contains("debug_assertions"));
        assert_eq!(
            linux.key_values().get("target_os"),
            Some(&BTreeSet::from(["linux".to_owned()]))
        );

        assert_eq!(linux.eval_flag("unix"), CfgEval::True);
        assert_eq!(linux.eval_flag("windows"), CfgEval::False);
        assert_eq!(linux.eval_key_value("target_os", "linux"), CfgEval::True);
        assert_eq!(linux.eval_key_value("target_os", "windows"), CfgEval::False);
        assert_eq!(linux.eval_key_value("target_os", "macos"), CfgEval::False);
        assert_eq!(linux.eval_key_value("target_family", "unix"), CfgEval::True);
        assert_eq!(
            linux.eval_key_value("target_family", "windows"),
            CfgEval::False
        );
        assert_eq!(linux.eval_key_value("target_arch", "x86_64"), CfgEval::True);
        assert_eq!(
            linux.eval_key_value("target_arch", "aarch64"),
            CfgEval::False
        );
        assert_eq!(linux.eval_key_value("target_env", "gnu"), CfgEval::True);
        assert_eq!(linux.eval_key_value("target_env", "msvc"), CfgEval::False);
        assert_eq!(linux.eval_key_value("target_abi", ""), CfgEval::True);
        assert_eq!(linux.eval_key_value("target_abi", "eabihf"), CfgEval::False);
        assert_eq!(
            linux.eval_key_value("target_endian", "little"),
            CfgEval::True
        );
        assert_eq!(
            linux.eval_key_value("target_pointer_width", "64"),
            CfgEval::True
        );
        assert_eq!(
            linux.eval_key_value("target_pointer_width", "32"),
            CfgEval::False
        );
        assert_eq!(
            linux.eval_key_value("target_vendor", "unknown"),
            CfgEval::True
        );
        assert_eq!(
            linux.eval_key_value("target_has_atomic", "64"),
            CfgEval::True
        );
        assert_eq!(
            linux.eval_key_value("target_has_atomic", "128"),
            CfgEval::False
        );
        assert_eq!(
            linux.eval_key_value("target_has_atomic_primitive_alignment", "64"),
            CfgEval::True
        );
        assert_eq!(
            linux.eval_key_value("target_has_atomic_primitive_alignment", "128"),
            CfgEval::False
        );

        // Dynamic, profile, feature, target_feature absence, and custom flags fail open.
        assert_eq!(linux.eval_flag("debug_assertions"), CfgEval::Unknown);
        assert_eq!(linux.eval_flag("test"), CfgEval::Unknown);
        assert_eq!(linux.eval_flag("miri"), CfgEval::Unknown);
        assert_eq!(linux.eval_flag("custom_flag"), CfgEval::Unknown);
        assert_eq!(linux.eval_key_value("feature", "serde"), CfgEval::Unknown);
        assert_eq!(linux.eval_key_value("panic", "unwind"), CfgEval::Unknown);
        assert_eq!(linux.eval_key_value("panic", "abort"), CfgEval::Unknown);
        assert_eq!(
            linux.eval_key_value("target_feature", "sse2"),
            CfgEval::True
        );
        assert_eq!(
            linux.eval_key_value("target_feature", "avx512f"),
            CfgEval::Unknown
        );
        assert_eq!(linux.eval_key_value("custom_key", "val"), CfgEval::Unknown);

        // Windows & macOS snapshots evaluate accurately regardless of host OS running tests.
        let win = HostCfg::parse_rustc_print_cfg(WINDOWS_CFG_SAMPLE);
        assert_eq!(win.eval_flag("windows"), CfgEval::True);
        assert_eq!(win.eval_flag("unix"), CfgEval::False);
        assert_eq!(win.eval_key_value("target_os", "windows"), CfgEval::True);
        assert_eq!(win.eval_key_value("target_os", "linux"), CfgEval::False);

        let mac = HostCfg::parse_rustc_print_cfg(MACOS_CFG_SAMPLE);
        assert_eq!(mac.eval_flag("unix"), CfgEval::True);
        assert_eq!(mac.eval_flag("windows"), CfgEval::False);
        assert_eq!(mac.eval_key_value("target_os", "macos"), CfgEval::True);
        assert_eq!(mac.eval_key_value("target_vendor", "apple"), CfgEval::True);
        assert_eq!(mac.eval_key_value("target_arch", "aarch64"), CfgEval::True);
        assert_eq!(mac.eval_key_value("target_env", ""), CfgEval::True);
        assert_eq!(mac.eval_key_value("target_env", "gnu"), CfgEval::False);
    }

    #[test]
    fn empty_and_partial_host_cfg_fail_open_safely() {
        let empty = HostCfg::default();
        assert!(empty.is_empty());
        assert_eq!(empty.eval_flag("unix"), CfgEval::Unknown);
        assert_eq!(empty.eval_flag("windows"), CfgEval::Unknown);
        assert_eq!(empty.eval_key_value("target_os", "linux"), CfgEval::Unknown);

        // Flag-only HostCfg without target_family still decides unix vs windows.
        let unix_only = HostCfg::from_parts(BTreeSet::from(["unix".to_owned()]), BTreeMap::new());
        assert_eq!(unix_only.eval_flag("unix"), CfgEval::True);
        assert_eq!(unix_only.eval_flag("windows"), CfgEval::False);

        // Family-only HostCfg without bare flag still decides unix/windows.
        let wasm_family = HostCfg::from_parts(
            BTreeSet::new(),
            BTreeMap::from([(
                "target_family".to_owned(),
                BTreeSet::from(["wasm".to_owned()]),
            )]),
        );
        assert_eq!(wasm_family.eval_flag("unix"), CfgEval::False);
        assert_eq!(wasm_family.eval_flag("windows"), CfgEval::False);

        // Malformed lines in parse_rustc_print_cfg are ignored safely.
        let parsed = HostCfg::parse_rustc_print_cfg("\n  \n=\"ignored\"\nbad=unquoted\nunix\n");
        assert!(parsed.flags().contains("unix"));
        assert!(parsed.key_values().is_empty());
    }

    #[test]
    fn current_process_matches_active_host_without_subprocesses() {
        let host = HostCfg::current_process();
        assert!(!host.is_empty());
        assert_eq!(
            host.eval_key_value("target_os", std::env::consts::OS),
            CfgEval::True
        );
        assert_eq!(
            host.eval_key_value("target_arch", std::env::consts::ARCH),
            CfgEval::True
        );
        if !std::env::consts::FAMILY.is_empty() {
            assert_eq!(
                host.eval_key_value("target_family", std::env::consts::FAMILY),
                CfgEval::True
            );
        }
        assert_eq!(
            host.eval_key_value("target_os", "__nonexistent_os__"),
            CfgEval::False
        );
        #[cfg(unix)]
        {
            assert_eq!(host.eval_flag("unix"), CfgEval::True);
            assert_eq!(host.eval_flag("windows"), CfgEval::False);
        }
        #[cfg(windows)]
        {
            assert_eq!(host.eval_flag("windows"), CfgEval::True);
            assert_eq!(host.eval_flag("unix"), CfgEval::False);
        }
        assert_eq!(host.eval_key_value("feature", "any"), CfgEval::Unknown);
    }

    #[test]
    fn host_cfg_evaluates_closed_active_features_with_kleene_and_fail_open() {
        // Default / unset active_features fails open even when host target info is present.
        let unset = HostCfg::parse_rustc_print_cfg(LINUX_CFG_SAMPLE);
        assert_eq!(unset.active_features(), None);
        assert_eq!(unset.eval_key_value("feature", "alpha"), CfgEval::Unknown);
        assert_eq!(
            unset.eval_key_value("feature", "alpha").not(),
            CfgEval::Unknown
        );

        // Empty closed feature set evaluates every feature predicate to False (not empty HostCfg).
        let empty_closed = HostCfg::default().with_active_features(BTreeSet::new());
        assert!(!empty_closed.is_empty());
        assert_eq!(empty_closed.active_features(), Some(&BTreeSet::new()));
        assert_eq!(
            empty_closed.eval_key_value("feature", "alpha"),
            CfgEval::False
        );
        assert_eq!(
            empty_closed.eval_key_value("feature", "alpha").not(),
            CfgEval::True
        );
        assert_eq!(empty_closed.eval_flag("unix"), CfgEval::Unknown);
        assert_eq!(
            empty_closed.eval_key_value("target_os", "linux"),
            CfgEval::Unknown
        );

        // Populated closed feature set combined with Linux target cfg.
        let with_alpha = HostCfg::parse_rustc_print_cfg(LINUX_CFG_SAMPLE)
            .with_active_features(BTreeSet::from(["alpha".to_owned(), "default".to_owned()]));
        assert_eq!(with_alpha.eval_key_value("feature", "alpha"), CfgEval::True);
        assert_eq!(with_alpha.eval_key_value("feature", "beta"), CfgEval::False);
        assert_eq!(
            with_alpha.eval_key_value("feature", "default"),
            CfgEval::True
        );

        // Kleene combinations with target keys and unknown/dynamic atoms.
        assert_eq!(
            CfgEval::all([
                with_alpha.eval_flag("unix"),
                with_alpha.eval_key_value("feature", "beta"),
            ]),
            CfgEval::False
        );
        assert_eq!(
            CfgEval::all([
                with_alpha.eval_flag("test"),
                with_alpha.eval_key_value("feature", "beta"),
            ]),
            CfgEval::False
        );
        assert_eq!(
            CfgEval::all([
                with_alpha.eval_flag("debug_assertions"),
                with_alpha.eval_key_value("feature", "alpha"),
            ]),
            CfgEval::Unknown
        );
        assert_eq!(
            CfgEval::any([
                with_alpha.eval_key_value("feature", "alpha"),
                with_alpha.eval_flag("custom_flag"),
            ]),
            CfgEval::True
        );
        assert_eq!(
            CfgEval::any([
                with_alpha.eval_key_value("feature", "beta"),
                with_alpha.eval_key_value("panic", "abort"),
            ]),
            CfgEval::Unknown
        );
        assert_eq!(
            CfgEval::any([
                with_alpha.eval_key_value("feature", "beta"),
                with_alpha.eval_flag("windows"),
            ]),
            CfgEval::False
        );

        // Non-deterministic keys remain Unknown even when active_features is closed.
        assert_eq!(with_alpha.eval_flag("debug_assertions"), CfgEval::Unknown);
        assert_eq!(with_alpha.eval_flag("test"), CfgEval::Unknown);
        assert_eq!(
            with_alpha.eval_key_value("panic", "unwind"),
            CfgEval::Unknown
        );
        assert_eq!(
            with_alpha.eval_key_value("target_feature", "avx512f"),
            CfgEval::Unknown
        );
        assert_eq!(
            with_alpha.eval_key_value("custom_key", "value"),
            CfgEval::Unknown
        );
    }
}
