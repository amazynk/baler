//! Just enough XML for xar tables of contents: elements, attributes, text and the standard
//! entities. No namespaces, DTDs or CDATA sections beyond skipping them.

#[derive(Debug, Default, Clone)]
pub(crate) struct Element {
    pub(crate) name: String,
    pub(crate) attrs: Vec<(String, String)>,
    pub(crate) text: String,
    pub(crate) children: Vec<Element>,
}

impl Element {
    pub(crate) fn child(&self, name: &str) -> Option<&Element> {
        self.children.iter().find(|c| c.name == name)
    }

    pub(crate) fn children<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> + 'a {
        self.children.iter().filter(move |c| c.name == name)
    }

    pub(crate) fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    pub(crate) fn text_of(&self, name: &str) -> Option<&str> {
        self.child(name).map(|c| c.text.trim())
    }
}

const MAX_DEPTH: usize = 256;

pub(crate) fn parse(text: &str) -> Result<Element, &'static str> {
    let mut stack: Vec<Element> = vec![Element::default()];
    let mut rest = text;
    while !rest.is_empty() {
        let Some(lt) = rest.find('<') else {
            push_text(&mut stack, rest)?;
            break;
        };
        push_text(&mut stack, &rest[..lt])?;
        rest = &rest[lt..];
        if let Some(r) = rest.strip_prefix("<!--") {
            rest = &r[r.find("-->").ok_or("unterminated comment")? + 3..];
        } else if let Some(r) = rest.strip_prefix("<![CDATA[") {
            let end = r.find("]]>").ok_or("unterminated CDATA")?;
            stack
                .last_mut()
                .ok_or("bad nesting")?
                .text
                .push_str(&r[..end]);
            rest = &r[end + 3..];
        } else if rest.starts_with("<?") || rest.starts_with("<!") {
            rest = &rest[rest.find('>').ok_or("unterminated declaration")? + 1..];
        } else if let Some(r) = rest.strip_prefix("</") {
            let end = r.find('>').ok_or("unterminated tag")?;
            let name = r[..end].trim();
            let done = stack.pop().ok_or("bad nesting")?;
            if done.name != name || stack.is_empty() {
                return Err("mismatched closing tag");
            }
            stack.last_mut().expect("checked").children.push(done);
            rest = &r[end + 1..];
        } else {
            let end = tag_end(rest).ok_or("unterminated tag")?;
            let inner = &rest[1..end];
            let (inner, empty) = match inner.strip_suffix('/') {
                Some(i) => (i, true),
                None => (inner, false),
            };
            let el = element(inner)?;
            if empty {
                stack.last_mut().ok_or("bad nesting")?.children.push(el);
            } else {
                if stack.len() > MAX_DEPTH {
                    return Err("nested too deeply");
                }
                stack.push(el);
            }
            rest = &rest[end + 1..];
        }
    }
    if stack.len() != 1 {
        return Err("unclosed element");
    }
    Ok(stack.pop().expect("one element"))
}

/// The `>` ending the tag at the start of `s`, skipping quoted attribute values.
fn tag_end(s: &str) -> Option<usize> {
    let mut quote = None;
    for (i, c) in s.char_indices() {
        match (quote, c) {
            (None, '"' | '\'') => quote = Some(c),
            (Some(q), c) if c == q => quote = None,
            (None, '>') => return Some(i),
            _ => {}
        }
    }
    None
}

fn element(inner: &str) -> Result<Element, &'static str> {
    let inner = inner.trim();
    let name_end = inner
        .find(|c: char| c.is_whitespace())
        .unwrap_or(inner.len());
    let mut el = Element {
        name: inner[..name_end].to_owned(),
        ..Element::default()
    };
    let mut rest = inner[name_end..].trim_start();
    while !rest.is_empty() {
        let eq = rest.find('=').ok_or("bad attribute")?;
        let key = rest[..eq].trim().to_owned();
        let after = rest[eq + 1..].trim_start();
        let q = after.chars().next().ok_or("bad attribute")?;
        if q != '"' && q != '\'' {
            return Err("unquoted attribute");
        }
        let close = after[1..].find(q).ok_or("unterminated attribute")?;
        el.attrs.push((key, unescape(&after[1..=close])?));
        rest = after[close + 2..].trim_start();
    }
    Ok(el)
}

fn push_text(stack: &mut [Element], raw: &str) -> Result<(), &'static str> {
    if let Some(top) = stack.last_mut()
        && !raw.is_empty()
    {
        top.text.push_str(&unescape(raw)?);
    }
    Ok(())
}

fn unescape(s: &str) -> Result<String, &'static str> {
    if !s.contains('&') {
        return Ok(s.to_owned());
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let semi = rest[amp..].find(';').ok_or("bad entity")? + amp;
        let name = &rest[amp + 1..semi];
        let c = match name {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let code = if let Some(hex) = name.strip_prefix("#x") {
                    u32::from_str_radix(hex, 16)
                } else if let Some(dec) = name.strip_prefix('#') {
                    dec.parse()
                } else {
                    return Err("unknown entity");
                };
                code.ok()
                    .and_then(char::from_u32)
                    .ok_or("bad character reference")?
            }
        };
        out.push(c);
        rest = &rest[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses() {
        let doc = super::parse(
            "<?xml version=\"1.0\"?><a x='1'><!-- c --><b>t &amp; u</b><c y=\"&lt;\"/>z</a>",
        )
        .unwrap();
        let a = &doc.children[0];
        assert_eq!(a.attr("x"), Some("1"));
        assert_eq!(a.text_of("b"), Some("t & u"));
        assert_eq!(a.child("c").unwrap().attr("y"), Some("<"));
        assert!(super::parse("<a><b></a>").is_err());
    }
}
