//! Exclusive XML Canonicalization 1.0 without comments
//! (<http://www.w3.org/2001/10/xml-exc-c14n#>), over a `roxmltree` tree.
//!
//! Only what XML-DSig needs for SAML: canonicalizing one element subtree,
//! optionally leaving out one descendant (the enveloped `ds:Signature`),
//! with an `InclusiveNamespaces` prefix list. The input document has no
//! DTD (`roxmltree` refuses them), so there are no default attributes or
//! external entities to account for. Line endings and attribute values
//! are already normalized by the parser, as the XPath data model requires.

use std::collections::BTreeMap;

use roxmltree::{Node, NodeType};

/// The prefix of an element or attribute, read from the source text (the
/// tree itself only keeps namespace URIs). Empty for unprefixed names.
fn prefix_of(qname: &str) -> &str {
    qname.split_once(':').map_or("", |(p, _)| p)
}

/// The qualified name of an element as written in the source.
pub(crate) fn element_qname<'a>(n: &Node<'a, '_>) -> &'a str {
    let src = n.document().input_text();
    let start = n.range().start + 1; // skip '<'
    let rest = &src[start..];
    let end = rest.find(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>').unwrap_or(rest.len());
    &rest[..end]
}

fn attr_qname<'a>(n: &Node<'a, '_>, a: &roxmltree::Attribute<'a, '_>) -> &'a str {
    &n.document().input_text()[a.range_qname()]
}

fn escape_text(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

fn escape_attr(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

/// Canonicalizes the subtree rooted at `root`, leaving out the subtree of
/// `exclude` (if any). `inclusive` is the `InclusiveNamespaces` PrefixList,
/// with `#default` naming the default namespace.
pub fn canonicalize(root: Node<'_, '_>, exclude: Option<Node<'_, '_>>, inclusive: &[String]) -> String {
    let mut out = String::new();
    // Namespace declarations rendered by output ancestors: prefix -> URI.
    // The default namespace starts out as the empty one.
    let mut rendered: BTreeMap<String, String> = BTreeMap::new();
    rendered.insert(String::new(), String::new());
    walk(root, exclude, inclusive, &rendered, &mut out);
    out
}

fn walk(n: Node<'_, '_>, exclude: Option<Node<'_, '_>>, inclusive: &[String], rendered: &BTreeMap<String, String>, out: &mut String) {
    if exclude.is_some_and(|x| x == n) {
        return;
    }
    match n.node_type() {
        NodeType::Element => element(n, exclude, inclusive, rendered, out),
        NodeType::Text => escape_text(n.text().unwrap_or_default(), out),
        NodeType::PI => {
            if let Some(pi) = n.pi() {
                out.push_str("<?");
                out.push_str(pi.target);
                if let Some(v) = pi.value.filter(|v| !v.is_empty()) {
                    out.push(' ');
                    out.push_str(v);
                }
                out.push_str("?>");
            }
        }
        NodeType::Comment | NodeType::Root => {}
    }
}

fn element(n: Node<'_, '_>, exclude: Option<Node<'_, '_>>, inclusive: &[String], rendered: &BTreeMap<String, String>, out: &mut String) {
    let qname = element_qname(&n);
    // Prefixes visibly utilized by this element and its attributes, plus
    // the inclusive ones that are in scope.
    let mut used: Vec<String> = vec![prefix_of(qname).to_owned()];
    for a in n.attributes() {
        let p = prefix_of(attr_qname(&n, &a));
        if !p.is_empty() {
            used.push(p.to_owned());
        }
    }
    for p in inclusive {
        used.push(if p == "#default" { String::new() } else { p.clone() });
    }
    used.sort();
    used.dedup();

    let mut mine = rendered.clone();
    let mut decls: Vec<(String, String)> = Vec::new();
    for p in used {
        if p == "xml" {
            continue;
        }
        let uri = n.namespaces().find(|ns| ns.name().unwrap_or_default() == p).map(|ns| ns.uri().to_owned());
        let uri = match (p.is_empty(), uri) {
            (_, Some(u)) => u,
            // No default namespace in scope: undeclare it only if an output
            // ancestor declared a non-empty one.
            (true, None) => String::new(),
            // An unbound inclusive prefix is simply not rendered.
            (false, None) => continue,
        };
        if mine.get(&p) != Some(&uri) {
            mine.insert(p.clone(), uri.clone());
            decls.push((p, uri));
        }
    }
    // Default namespace first, then by prefix (already sorted).
    out.push('<');
    out.push_str(qname);
    for (p, uri) in &decls {
        if p.is_empty() {
            out.push_str(" xmlns=\"");
        } else {
            out.push_str(" xmlns:");
            out.push_str(p);
            out.push_str("=\"");
        }
        escape_attr(uri, out);
        out.push('"');
    }
    // Attributes: by namespace URI (none first), then local name.
    let mut attrs: Vec<_> = n.attributes().collect();
    attrs.sort_by(|a, b| (a.namespace().unwrap_or_default(), a.name()).cmp(&(b.namespace().unwrap_or_default(), b.name())));
    for a in attrs {
        out.push(' ');
        out.push_str(attr_qname(&n, &a));
        out.push_str("=\"");
        escape_attr(a.value(), out);
        out.push('"');
    }
    out.push('>');
    for c in n.children() {
        walk(c, exclude, inclusive, &mine, out);
    }
    out.push_str("</");
    out.push_str(qname);
    out.push('>');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c14n(xml: &str, path: &[&str], incl: &[&str]) -> String {
        let doc = roxmltree::Document::parse(xml).unwrap();
        let mut n = doc.root_element();
        for p in path {
            n = n.children().find(|c| c.is_element() && c.tag_name().name() == *p).unwrap();
        }
        canonicalize(n, None, &incl.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn subtree_renders_only_utilized_namespaces() {
        let xml = r#"<a:Root xmlns:a="urn:a" xmlns:b="urn:b" xmlns="urn:d"><a:Child b:x="1" y='2&amp;"'>t&lt;&gt;<!-- c --><Inner/></a:Child></a:Root>"#;
        assert_eq!(
            c14n(xml, &["Child"], &[]),
            r#"<a:Child xmlns:a="urn:a" xmlns:b="urn:b" y="2&amp;&quot;" b:x="1">t&lt;&gt;<Inner xmlns="urn:d"></Inner></a:Child>"#
        );
    }

    #[test]
    fn inclusive_prefixes_and_default_undeclaration() {
        let xml = r#"<Root xmlns="urn:d" xmlns:x="urn:x"><Child xmlns=""><y:G xmlns:y="urn:y"/></Child></Root>"#;
        assert_eq!(c14n(xml, &[], &["x"]), r#"<Root xmlns="urn:d" xmlns:x="urn:x"><Child xmlns=""><y:G xmlns:y="urn:y"></y:G></Child></Root>"#);
        // Starting at the child, no default was rendered, so none is undeclared.
        assert_eq!(c14n(xml, &["Child"], &[]), r#"<Child><y:G xmlns:y="urn:y"></y:G></Child>"#);
    }

    #[test]
    fn attribute_whitespace_is_escaped() {
        let xml = "<R a=\"x&#9;y&#10;z&#13;\">a\r\nb</R>";
        assert_eq!(c14n(xml, &[], &[]), "<R a=\"x&#x9;y&#xA;z&#xD;\">a\nb</R>");
    }
}
