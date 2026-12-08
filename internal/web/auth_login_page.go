package web

import (
	"net/http"
)

// loginPage renders the HTML login page.
func (a *AuthHandler) LoginPage(w http.ResponseWriter, r *http.Request, redirect string) {
	if w == nil || a.cfg == nil || !a.cfg.Enabled {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	html := loginHTMLTemplate(redirect)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(html))
}

// loginHTMLTemplate returns the HTML for the login page.
func loginHTMLTemplate(redirect string) string {
	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Login</title>
<style>
body{font-family:system-ui;display:grid;place-items:center;margin:0;height:100vh;background:#264653;color:white;}
.card{background:#1e293b;padding:2rem;border-radius:.5rem;text-align:center;}
form{display:flex;flex-direction:column;gap:.75rem;}
input{padding:.5rem;margin:.25rem;width:22rem;font-size:1rem;background:#0f172a;border:1px solid #334155;color:white;border-radius:.25rem;}
button{margin-top:.25rem;padding:.5rem 1.5rem;background:#38bdf8;border:none;color:#0f172a;font-weight:bold;font-size:1rem;border-radius:.25rem;}
</style>
</head>
<body>
<div class="card">
  <h1>Login - netscreen-nsm-go</h1>
  <p style="color:#94a3b8;margin-bottom:1rem;">Use your configured account credentials</p>
  
  <form action="/" method="post" id="loginForm">
    <input type="hidden" name="redirect" value="' + redirect + '">
    
    <div style="margin:.5rem;"><label for="username">Username:</label> <input type="text" id="username" name="username" placeholder="admin" required></div>
    <div style="margin:.5rem;"><label for="password">Password:</label> <input type="password" id="password" name="password" placeholder="Enter your password" required></div>
    
    <button type="submit">Login</button>
  </form>
</div>

<script>
document.getElementById('loginForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const formData = new FormData(e.target);
  
  // Submit via AJAX
  fetch('/', {method: 'POST', body: formData})
    .then(r => {
      if (r.ok) location.reload();
      else throw new Error('Login failed');
    })
    .catch(() => {
      e.target.reset();
      alert('Invalid credentials. Please try again.');
    });
});

// Allow pressing Enter to submit
document.getElementById('loginForm').addEventListener('keypress', e => {
  if (e.key === 'Enter') document.getElementById('loginForm').dispatchEvent(new Event('submit'));
});
</script>
</body>
</html>`
}
