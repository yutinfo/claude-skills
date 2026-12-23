const ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

export function escapeHtml(text) {
  return String(text).replace(/[&<>"']/g, (ch) => ESCAPES[ch]);
}

// Public member page. Everything a member typed goes through escapeHtml.
export function memberPage(user) {
  return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>${escapeHtml(user.displayName)} - Riverside Runners</title></head>
<body>
<h1>${escapeHtml(user.displayName)}</h1>
<p class="bio">${escapeHtml(user.bio)}</p>
</body>
</html>
`;
}
