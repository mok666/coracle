use coracle_ports::{KubeObject, WatchEvent, WatchEventKind};

/// Projects a committed Watch event onto a selector-filtered Watch stream (Invariant P2).
///
/// Both the object state after the event (`object`) and before it (`prev_object`) are
/// evaluated against `matches`, mirroring the Kubernetes watch cache semantics:
///
/// | before | after | delivered as |
/// |--------|-------|--------------|
/// | match  | match | `Modified`   |
/// | match  | miss  | `Deleted` (previous state stamped with the event RV) |
/// | miss   | match | `Added`      |
/// | miss   | miss  | dropped      |
///
/// Bookmarks are always delivered unchanged. Pure, panic-free and zero I/O, so it is
/// shared verbatim by both adapters (P7).
pub fn project_watch_event<M>(ev: &WatchEvent, matches: M) -> Option<WatchEvent>
where
    M: Fn(&KubeObject) -> bool,
{
    let now = ev.object.as_ref().is_some_and(&matches);
    let before = ev.prev_object.as_ref().is_some_and(&matches);
    let kind = match ev.kind {
        WatchEventKind::Bookmark => return Some(ev.clone()),
        WatchEventKind::Added => {
            if now {
                WatchEventKind::Added
            } else {
                return None;
            }
        }
        WatchEventKind::Modified => match (ev.prev_object.is_some(), before, now) {
            (_, true, true) | (false, _, true) => WatchEventKind::Modified,
            (true, false, true) => WatchEventKind::Added,
            (true, true, false) => {
                let mut last = ev.prev_object.clone()?;
                last.meta_mut().resource_version = ev.resource_version;
                return Some(WatchEvent {
                    kind: WatchEventKind::Deleted,
                    resource_version: ev.resource_version,
                    resource_kind: ev.resource_kind,
                    namespace: ev.namespace.clone(),
                    object: Some(last),
                    prev_object: ev.prev_object.clone(),
                });
            }
            (_, false, false) | (false, true, false) => return None,
        },
        WatchEventKind::Deleted => {
            if now || before {
                WatchEventKind::Deleted
            } else {
                return None;
            }
        }
    };
    let mut out = ev.clone();
    out.kind = kind;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use coracle_ports::{ConfigMap, ObjectMeta, ResourceKind, ResourceVersion};

    fn cm(label: &str) -> KubeObject {
        let mut meta = ObjectMeta::new("c", Some("ns".to_owned()));
        meta.labels.insert("app".to_owned(), label.to_owned());
        KubeObject::ConfigMap(ConfigMap {
            meta,
            data: Default::default(),
        })
    }

    fn ev(kind: WatchEventKind, prev: Option<&str>, now: Option<&str>) -> WatchEvent {
        WatchEvent {
            kind,
            resource_version: ResourceVersion::new(9),
            resource_kind: ResourceKind::ConfigMap,
            namespace: Some("ns".to_owned()),
            object: now.map(cm),
            prev_object: prev.map(cm),
        }
    }

    fn is_web(o: &KubeObject) -> bool {
        o.meta().labels.get("app").map(String::as_str) == Some("web")
    }

    #[test]
    fn selector_transitions_follow_kubernetes_watch_cache() {
        let k = |e: Option<WatchEvent>| e.map(|e| e.kind);
        use WatchEventKind::*;
        assert_eq!(
            k(project_watch_event(&ev(Added, None, Some("web")), is_web)),
            Some(Added)
        );
        assert_eq!(
            k(project_watch_event(&ev(Added, None, Some("db")), is_web)),
            None
        );
        assert_eq!(
            k(project_watch_event(
                &ev(Modified, Some("web"), Some("web")),
                is_web
            )),
            Some(Modified)
        );
        let left = project_watch_event(&ev(Modified, Some("web"), Some("db")), is_web);
        assert_eq!(k(left.clone()), Some(Deleted));
        let left_obj = left.and_then(|e| e.object);
        assert!(left_obj.as_ref().is_some_and(is_web));
        assert_eq!(
            left_obj.map(|o| o.meta().resource_version),
            Some(ResourceVersion::new(9))
        );
        assert_eq!(
            k(project_watch_event(
                &ev(Modified, Some("db"), Some("web")),
                is_web
            )),
            Some(Added)
        );
        assert_eq!(
            k(project_watch_event(
                &ev(Modified, Some("db"), Some("db")),
                is_web
            )),
            None
        );
        assert_eq!(
            k(project_watch_event(
                &ev(Deleted, Some("web"), Some("web")),
                is_web
            )),
            Some(Deleted)
        );
        assert_eq!(
            k(project_watch_event(
                &ev(Deleted, Some("db"), Some("db")),
                is_web
            )),
            None
        );
        assert_eq!(
            k(project_watch_event(&ev(Bookmark, None, None), is_web)),
            Some(Bookmark)
        );
    }
}
