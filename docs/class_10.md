# Class 10 Verification Report: Stored XSS Fix (NotesApp Flaw #10)

## 1. Vulnerability Cause
In NotesApp, grade comments (`n.comment`) were rendered in Jinja templates inside a `{% autoescape false %}` block, which disabled default HTML escaping. When a teacher saved a comment containing `<script>` tags, the browser executed the payload as JavaScript when rendering the page, resulting in a Stored Cross-Site Scripting (Stored XSS) vulnerability.

---

## 2. Modified Files and Code Changes
Two template files in the repository were updated to remove `{% autoescape false %}` and restore default template auto-escaping:

- `web/templates/dashboard.html`
- `web/templates/teacher.html`

### Before (Vulnerable)
```html
<td>{% autoescape false %}{{ n.comment }}{% endautoescape %}</td>