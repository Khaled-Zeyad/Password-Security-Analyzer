# Password Security Analyzer

A browser-based tool that checks how strong a password is. It follows NIST SP 800-63B guidelines and checks if the password has appeared in real data breaches.

No backend, no accounts, no data stored anywhere. Everything runs in the browser.

---

## What it does

You type a password and it instantly shows you:

- How long it is and its entropy in bits
- An estimate of how long it would take to crack
- Whether it passes NIST length and entropy requirements
- Whether it contains uppercase, lowercase, numbers, or special characters
- Whether it has repeated or sequential characters like "aaa" or "123"
- Whether it is a known common password like "password" or "qwerty"

When you click the analyze button it also checks the password against the HaveIBeenPwned breach database to see if it showed up in any real data leaks.

---

## How the breach check works

It uses a method called k-anonymity. Your password is never sent to any server.

What actually happens is the tool hashes your password with SHA-1, takes only the first 5 characters of that hash, and sends those 5 characters to the HaveIBeenPwned API. The API returns a list of all hashes that start with those 5 characters and the tool checks locally if your full hash is in that list.

This means the API never sees your actual password or even your full hash.

---

## How to run it

The tool is live at https://pwd-security-analyzer.netlify.app

Or you can download the repo and open `index.html` directly in your browser. No installs, no servers, no setup.

---

## Stack

Pure HTML, CSS, and vanilla JavaScript. Uses the Web Crypto API built into the browser for SHA-1 hashing and the HaveIBeenPwned v3 API for breach checking.

---

## References

NIST SP 800-63B Digital Identity Guidelines: https://pages.nist.gov/800-63-3/sp800-63b.html

HaveIBeenPwned API: https://haveibeenpwned.com/API/v3
