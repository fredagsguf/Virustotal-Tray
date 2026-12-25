//! Tells screen readers what is in the window, through UI Automation.

use crate::app::Filter;
use crate::view::{Id, Role, Scene, Widget};
use accesskit::{Action, Live, Node, NodeId, Rect, Toggled, TreeId, TreeInfo, TreeUpdate};

const ROOT: NodeId = NodeId(1);

fn node_id(id: Id) -> NodeId {
    NodeId(match id {
        Id::Row(n) => 1000 + n as u64,
        Id::Text(n) => 2000 + n as u64,
        Id::Thumb(n) => 90 + n as u64,
        Id::Filter(Filter::All) => 80,
        Id::Filter(Filter::Flagged) => 81,
        Id::Filter(Filter::Clean) => 82,
        Id::Minimize => 2,
        Id::Maximize => 3,
        Id::Close => 4,
        Id::Lookup => 10,
        Id::LookupGo => 11,
        Id::File => 12,
        Id::Settings => 13,
        Id::Back => 14,
        Id::AddKey => 15,
        Id::DismissNotice => 16,
        Id::KeyInput => 17,
        Id::KeySave => 18,
        Id::KeyGet => 19,
        Id::Watch => 20,
        Id::Notify => 21,
        Id::Startup => 22,
        Id::Open => 23,
        Id::Rescan => 24,
        Id::Copy => 25,
        Id::AllHits => 26,
        Id::MoreHits => 27,
        Id::Details => 28,
    })
}

pub fn find(scene: &Scene, node: NodeId) -> Option<Id> {
    scene.widgets.iter().map(|w| w.id).find(|id| node_id(*id) == node)
}

pub fn tree(scene: &Scene, focus: Option<Id>, scale: f32, lookup: &str) -> TreeUpdate {
    let shown = || scene.widgets.iter().filter(|w| w.role != Role::None);
    let mut root = Node::new(accesskit::Role::Window);
    root.set_label("VirusTotal Tray");
    root.set_children(shown().map(|w| node_id(w.id)).collect::<Vec<_>>());
    let mut nodes = vec![(ROOT, root)];
    nodes.extend(shown().map(|w| (node_id(w.id), node(w, scale, lookup))));
    let focus = focus.filter(|id| scene.widget(*id).is_some()).map_or(ROOT, node_id);
    let mut info = TreeInfo::new(ROOT);
    info.toolkit_name = Some("VirusTotal Tray".into());
    TreeUpdate { nodes, tree: Some(info), tree_id: TreeId::ROOT, focus }
}

fn node(w: &Widget, scale: f32, lookup: &str) -> Node {
    let mut node = Node::new(match w.role {
        Role::Button | Role::Caption | Role::Expander => accesskit::Role::Button,
        Role::Link => accesskit::Role::Link,
        Role::Switch => accesskit::Role::Switch,
        Role::Tab => accesskit::Role::Tab,
        Role::Row => accesskit::Role::ListItem,
        Role::Input if w.id == Id::KeyInput => accesskit::Role::PasswordInput,
        Role::Input => accesskit::Role::TextInput,
        Role::Heading => accesskit::Role::Heading,
        Role::Label | Role::Live | Role::None => accesskit::Role::Label,
    });
    if matches!(w.role, Role::Label | Role::Live) {
        node.set_value(w.label.as_str());
    } else {
        node.set_label(w.label.as_str());
    }
    let at = |v: f32| f64::from(v * scale);
    node.set_bounds(Rect { x0: at(w.rect.x), y0: at(w.rect.y), x1: at(w.rect.right()), y1: at(w.rect.bottom()) });
    match w.role {
        Role::Switch => node.set_toggled(if w.on { Toggled::True } else { Toggled::False }),
        Role::Tab | Role::Row => node.set_selected(w.on),
        Role::Expander => node.set_expanded(w.on),
        Role::Live => node.set_live(Live::Polite),
        Role::Input if w.id == Id::Lookup => {
            node.set_value(lookup);
            node.add_action(Action::SetValue);
        }
        _ => {}
    }
    if w.disabled {
        node.set_disabled();
    } else if w.role == Role::Caption {
        node.add_action(Action::Click);
    } else if w.focusable() {
        node.add_action(Action::Focus);
        node.add_action(Action::Click);
    }
    node
}
