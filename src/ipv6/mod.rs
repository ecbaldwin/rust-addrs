mod prefix;

pub use prefix::{Mask, ParseError, Prefix};

/// An immutable IPv6 prefix table.
pub type Table<T> = crate::table::Table<Prefix, T>;

/// A mutable IPv6 prefix table.
pub type TableMut<T> = crate::table::TableMut<Prefix, T>;

/// An immutable IPv6 prefix set.
pub type Set = crate::set::Set<Prefix>;

/// A mutable IPv6 prefix set.
pub type SetMut = crate::set::SetMut<Prefix>;

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    #[test]
    fn insert_and_get() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        assert_eq!(t.get(p("2001:db8::/32")), Some(1));
        assert_eq!(t.get(p("2001:db8::/48")), None);
        assert!(t.is_valid());
    }

    #[test]
    fn insert_duplicate_fails() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        assert!(t.insert(p("2001:db8::/32"), 2).is_err());
    }

    #[test]
    fn update_existing() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        t.update(p("2001:db8::/32"), 2).unwrap();
        assert_eq!(t.get(p("2001:db8::/32")), Some(2));
        assert!(t.is_valid());
    }

    #[test]
    fn update_missing_fails() {
        let mut t = TableMut::<i32>::new();
        assert!(t.update(p("2001:db8::/32"), 1).is_err());
    }

    #[test]
    fn insert_or_update() {
        let mut t = TableMut::<i32>::new();
        t.insert_or_update(p("2001:db8::/32"), 1);
        t.insert_or_update(p("2001:db8::/32"), 2);
        assert_eq!(t.get(p("2001:db8::/32")), Some(2));
        assert!(t.is_valid());
    }

    #[test]
    fn remove() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        t.remove(p("2001:db8::/32")).unwrap();
        assert_eq!(t.get(p("2001:db8::/32")), None);
        assert_eq!(t.num_entries(), 0);
        assert!(t.is_valid());
    }

    #[test]
    fn remove_not_found() {
        let mut t = TableMut::<i32>::new();
        assert!(t.remove(p("2001:db8::/32")).is_err());
    }

    #[test]
    fn longest_match() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        t.insert(p("2001:db8:cafe::/48"), 2).unwrap();
        let (pref, val) = t.longest_match(p("2001:db8:cafe::1/128")).unwrap();
        assert_eq!(pref, p("2001:db8:cafe::/48"));
        assert_eq!(val, 2);
        assert!(t.is_valid());
    }

    #[test]
    fn longest_match_falls_back_to_shorter() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        // No /48 entry; should match /32.
        let (pref, val) = t.longest_match(p("2001:db8:cafe::1/128")).unwrap();
        assert_eq!(pref, p("2001:db8::/32"));
        assert_eq!(val, 1);
    }

    #[test]
    fn longest_match_not_found() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        assert!(t.longest_match(p("fc00::1/128")).is_none());
    }

    #[test]
    fn walk_order() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        t.insert(p("2001:db8:cafe::/48"), 2).unwrap();
        t.insert(p("fc00::/7"), 3).unwrap();

        let mut visited: Vec<Prefix> = Vec::new();
        t.walk(|prefix, _| visited.push(prefix));

        assert_eq!(
            visited,
            vec![p("2001:db8::/32"), p("2001:db8:cafe::/48"), p("fc00::/7")]
        );
    }

    #[test]
    fn snapshot_independence() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        let snap = t.table();
        t.insert(p("2001:db8:cafe::/48"), 2).unwrap();

        assert_eq!(snap.get(p("2001:db8:cafe::/48")), None);
        assert_eq!(snap.num_entries(), 1);
        assert_eq!(t.num_entries(), 2);
    }

    #[test]
    fn build_from_table() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        let frozen = t.build();
        assert_eq!(frozen.get(p("2001:db8::/32")), Some(1));
        assert!(frozen.is_valid());
    }

    #[test]
    fn num_entries() {
        let mut t = TableMut::<i32>::new();
        assert_eq!(t.num_entries(), 0);
        t.insert(p("2001:db8::/32"), 1).unwrap();
        assert_eq!(t.num_entries(), 1);
        t.insert(p("fc00::/7"), 2).unwrap();
        assert_eq!(t.num_entries(), 2);
        t.remove(p("2001:db8::/32")).unwrap();
        assert_eq!(t.num_entries(), 1);
    }

    #[test]
    fn disjoint_prefixes_valid() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        t.insert(p("fc00::/7"), 2).unwrap();
        t.insert(p("::1/128"), 3).unwrap();
        assert!(t.is_valid());
        assert_eq!(t.num_entries(), 3);
    }

    #[test]
    fn default_route() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("::/0"), 0).unwrap();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        let (pref, _) = t.longest_match(p("fc00::1/128")).unwrap();
        assert_eq!(pref, p("::/0"));
        assert!(t.is_valid());
    }

    #[test]
    fn map_values() {
        let mut t = TableMut::<i32>::new();
        t.insert(p("2001:db8::/32"), 1).unwrap();
        t.insert(p("fc00::/7"), 2).unwrap();
        t.map(|_, v| v * 10);
        assert_eq!(t.get(p("2001:db8::/32")), Some(10));
        assert_eq!(t.get(p("fc00::/7")), Some(20));
        assert!(t.is_valid());
    }
}
