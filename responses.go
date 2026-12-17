package main

import (
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"strings"
)

const serverHeader = "Apache/2.4.58 (Ubuntu)"

func parseForm (b []byte) (map[string][]string, error) {
	v, err := url.ParseQuery(string(b))
	return v, err
}

const apacheDefault = `<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
  <head>
    <meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
    <title>Apache2 Ubuntu Default Page: It works</title>
  </head>
  <body>
    <div class="main_page">
      <div class="page_header floating_element">
        <span class="floating_element">Apache2 Default Page</span>
      </div>
      <div class="content_section floating_element">
        <div class="section_header section_header_red">It works!</div>
        <p>This is the default welcome page used to test the correct operation of the Apache2 server after
        installation on Ubuntu systems. If you can read this page, it means that the Apache HTTP server installed at
        this site is working properly. You should <b>replace this file</b> (located at <tt>/var/www/html/index.html</tt>)
        before continuing to operate your HTTP server.</p>
      </div>
    </div>
  </body>
</html>
`

const loginPage = `<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>%s</title></head>
<body style="font-family:sans-serif;background:#f1f1f1">
<div style="width:320px;margin:100px auto;background:#fff;padding:24px;border:1px solid #ddd">
<h2>%s</h2>%s
<form method="post" action="%s">
<p><label>Username<br><input type="text" name="username" style="width:100%%"></label></p>
<p><label>Password<br><input type="password" name="password" style="width:100%%"></label></p>
<p><input type="submit" value="Log In"></p>
</form></div></body></html>
`

// Fake secrets: deliberately invalid, but plausible enough to be tried
// elsewhere. Grep your other logs for them to spot reuse.
const fakeEnv = `APP_NAME=Laravel
APP_ENV=production
APP_KEY=base64:Q2hhbmdlTWVQbGVhc2VUaGlzSXNOb3RSZWFsMTIzNDU=
APP_DEBUG=false
APP_URL=http://localhost

DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=app_prod
DB_USERNAME=app_user
DB_PASSWORD=Tr0ub4dor-staging-2023

MAIL_MAILER=smtp
MAIL_HOST=smtp.mailgun.org
MAIL_USERNAME=postmaster@mg.example.com
MAIL_PASSWORD=key-3ax6xnjp29jd6fds4gc373sgvjxteol0

AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
AWS_DEFAULT_REGION=us-east-1
`

const fakeGitConfig = `[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
	logallrefupdates = true
[remote "origin"]
	url = https://github.com/example-corp/webapp.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
	remote = origin
	merge = refs/heads/main
`

const robots = "User-agent: *\nDisallow: /admin/\nDisallow: /backup/\n"

func notFound(r *http.Request) string {
	host, port := r.Host, "80"
	if h, p, err := net.SplitHostPort(r.Host); err == nil {
		host, port = h, p
	} else if r.TLS != nil {
		port = "443"
	}
	if host == "" {
		host = "localhost"
	}
	return fmt.Sprintf(`<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head>
<title>404 Not Found</title>
</head><body>
<h1>Not Found</h1>
<p>The requested URL was not found on this server.</p>
<hr>
<address>%s Server at %s Port %s</address>
</body></html>
`, serverHeader, html.EscapeString(host), port)
}

var loginPaths = map[string]string{
	"/wp-login.php":   "WordPress",
	"/wp-admin":       "WordPress",
	"/wp-admin/":      "WordPress",
	"/admin":          "Administration",
	"/admin/":         "Administration",
	"/login":          "Sign in",
	"/user/login":     "Sign in",
	"/phpmyadmin/":    "phpMyAdmin",
	"/phpmyadmin":     "phpMyAdmin",
	"/administrator/": "Joomla! Administration",
	"/manager/html":   "Tomcat Manager",
}

// respond writes a fake response and returns (status, template name).
func respond(w http.ResponseWriter, r *http.Request, loginAttempt bool) (int, string) {
	h := w.Header()
	h.Set("Server", serverHeader)
	h.Set("Content-Type", "text/html; charset=UTF-8")
	path := r.URL.Path

	write := func(status int, tmpl, body string) (int, string) {
		w.WriteHeader(status)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(body))
		}
		return status, tmpl
	}

	if title, ok := loginPaths[strings.ToLower(path)]; ok {
		msg := ""
		if loginAttempt {
			msg = `<p style="color:#c00">Invalid username or password.</p>`
		}
		return write(http.StatusOK, "login", fmt.Sprintf(loginPage, title, title, msg, path))
	}

	switch path {
	case "/", "/index.html":
		return write(http.StatusOK, "apache_default", apacheDefault)
	case "/.env":
		h.Set("Content-Type", "text/plain")
		return write(http.StatusOK, "env", fakeEnv)
	case "/.git/config":
		h.Set("Content-Type", "text/plain")
		return write(http.StatusOK, "git_config", fakeGitConfig)
	case "/.git/HEAD":
		h.Set("Content-Type", "text/plain")
		return write(http.StatusOK, "git_head", "ref: refs/heads/main\n")
	case "/robots.txt":
		h.Set("Content-Type", "text/plain")
		return write(http.StatusOK, "robots", robots)
	}
	return write(http.StatusNotFound, "404", notFound(r))
}
