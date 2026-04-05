// ──────────────────────────────────────────────
// Common passwords list (top 20 for demo)
// ──────────────────────────────────────────────
const COMMON = new Set([
  'password','123456','12345678','qwerty','abc123','monkey','1234567',
  'letmein','trustno1','dragon','baseball','iloveyou','master','sunshine',
  'ashley','bailey','passw0rd','shadow','123123','654321','superman',
  'password1','qwerty123','admin','welcome','login','hello','princess'
]);

// ──────────────────────────────────────────────
// Entropy calculation
// ──────────────────────────────────────────────
function calcEntropy(pw) {
  if (!pw) return 0;
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 32;
  return Math.round(pw.length * Math.log2(pool || 1));
}

// ──────────────────────────────────────────────
// Crack time estimate (100 billion guesses/sec)
// ──────────────────────────────────────────────
function crackTime(entropy) {
  if (entropy === 0) return '—';
  const guesses = Math.pow(2, entropy);
  const seconds = guesses / 2 / 1e11; // average case
  if (seconds < 1) return '< 1 sec';
  if (seconds < 60) return Math.round(seconds) + ' sec';
  if (seconds < 3600) return Math.round(seconds/60) + ' min';
  if (seconds < 86400) return Math.round(seconds/3600) + ' hrs';
  if (seconds < 365*86400) return Math.round(seconds/86400) + ' days';
  if (seconds < 1000*365*86400) return Math.round(seconds/(365*86400)) + ' yrs';
  return '> 1000 yrs';
}

// ──────────────────────────────────────────────
// SHA-1 for HIBP k-anonymity
// ──────────────────────────────────────────────
async function sha1(str) {
  const enc = new TextEncoder().encode(str);
  const buf = await crypto.subtle.digest('SHA-1', enc);
  return Array.from(new Uint8Array(buf))
    .map(b => b.toString(16).padStart(2,'0'))
    .join('').toUpperCase();
}

// ──────────────────────────────────────────────
// HaveIBeenPwned check (k-anonymity model)
// ──────────────────────────────────────────────
async function checkBreach(pw) {
  const hash = await sha1(pw);
  const prefix = hash.slice(0, 5);
  const suffix = hash.slice(5);
  const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
    headers: { 'Add-Padding': 'true' }
  });
  const text = await res.text();
  const lines = text.split('\n');
  for (const line of lines) {
    const [h, count] = line.trim().split(':');
    if (h === suffix) return parseInt(count);
  }
  return 0;
}

// ──────────────────────────────────────────────
// Helpers
// ──────────────────────────────────────────────
function hasRepeats(pw) {
  return /(.)\1{2,}/.test(pw);
}

function hasSequential(pw) {
  const seqs = ['abcdefghijklmnopqrstuvwxyz','0123456789','qwertyuiop','asdfghjkl','zxcvbnm'];
  const p = pw.toLowerCase();
  for (const s of seqs) {
    for (let i = 0; i < s.length - 2; i++) {
      if (p.includes(s.slice(i, i+3))) return true;
    }
  }
  return false;
}

// ──────────────────────────────────────────────
// UI update
// ──────────────────────────────────────────────
function setCheck(id, ok) {
  const el = document.getElementById(id);
  el.classList.toggle('ok', ok);
}

function updateUI(pw) {
  const len = pw.length;
  const entropy = calcEntropy(pw);
  const hasUp = /[A-Z]/.test(pw);
  const hasLo = /[a-z]/.test(pw);
  const hasNum = /[0-9]/.test(pw);
  const hasSpec = /[^a-zA-Z0-9]/.test(pw);
  const noRepeat = !hasRepeats(pw);
  const noSeq = !hasSequential(pw);
  const longEnough = len >= 15;
  const entropyOk = entropy >= 50;

  // Metrics
  document.getElementById('metLen').textContent = len;
  document.getElementById('metEntropy').textContent = entropy;
  document.getElementById('metCrack').textContent = crackTime(entropy);

  // Checks
  setCheck('chkLen', longEnough);
  setCheck('chkUpper', hasUp);
  setCheck('chkLower', hasLo);
  setCheck('chkNum', hasNum);
  setCheck('chkSpecial', hasSpec);
  setCheck('chkEntropy', entropyOk);
  setCheck('chkNoRepeat', noRepeat && len > 0);
  setCheck('chkNoSeq', noSeq && len > 0);

  // NIST rows
  const nistLen = document.getElementById('nistLen');
  nistLen.textContent = longEnough ? '✓ PASS' : '✗ FAIL';
  nistLen.className = longEnough ? 'nist-ok' : 'nist-fail';

  const nistCommon = document.getElementById('nistCommon');
  if (pw.length === 0) {
    nistCommon.textContent = '? PENDING'; nistCommon.className = 'nist-warn';
  } else if (COMMON.has(pw.toLowerCase())) {
    nistCommon.textContent = '✗ FAIL — COMMON PASSWORD'; nistCommon.className = 'nist-fail';
  } else {
    nistCommon.textContent = '✓ PASS'; nistCommon.className = 'nist-ok';
  }

  const nistEntropy = document.getElementById('nistEntropy');
  nistEntropy.textContent = entropyOk ? '✓ PASS' : '✗ FAIL';
  nistEntropy.className = entropyOk ? 'nist-ok' : 'nist-fail';

  // Strength score (0–5)
  let score = 0;
  if (len >= 8) score++;
  if (len >= 15) score++;
  if (hasUp && hasLo) score++;
  if (hasNum) score++;
  if (hasSpec) score++;
  if (entropyOk) score = Math.max(score, 3);

  const pct = pw.length === 0 ? 0 : Math.round((score / 5) * 100);
  const colors = ['#ff3d5a','#ff3d5a','#ffb800','#ffb800','#00c8ff','#00ff9d'];
  const labels = ['—','VERY WEAK','WEAK','FAIR','STRONG','VERY STRONG'];
  const fill = document.getElementById('barFill');
  fill.style.width = pct + '%';
  fill.style.background = colors[score];
  const lbl = document.getElementById('strengthLabel');
  lbl.textContent = pw.length === 0 ? '—' : labels[score];
  lbl.style.color = pw.length === 0 ? 'var(--dim)' : colors[score];

  // Submit button
  document.getElementById('submitBtn').disabled = pw.length < 6;
}

// ──────────────────────────────────────────────
// Events
// ──────────────────────────────────────────────
const input = document.getElementById('pwInput');

input.addEventListener('input', () => {
  updateUI(input.value);
  // Reset breach panel on new input
  const bp = document.getElementById('breachPanel');
  bp.style.display = 'none';
});

document.getElementById('toggleVis').addEventListener('click', () => {
  input.type = input.type === 'password' ? 'text' : 'password';
});

document.getElementById('submitBtn').addEventListener('click', async () => {
  const pw = input.value;
  if (!pw) return;

  const bp = document.getElementById('breachPanel');
  const btn = document.getElementById('submitBtn');
  const txt = document.getElementById('submitTxt');

  bp.style.display = 'block';
  bp.className = 'breach-panel loading';
  bp.innerHTML = '<span class="spinner"></span> QUERYING BREACH DATABASE...';
  btn.disabled = true;
  txt.textContent = '⏳ CHECKING...';

  try {
    const count = await checkBreach(pw);
    if (count > 0) {
      bp.className = 'breach-panel danger';
      bp.innerHTML = `⚠ PASSWORD FOUND IN BREACH DATABASE<br><br>Exposed <strong>${count.toLocaleString()}</strong> times in known data leaks.<br>This password is NOT safe to use.`;
    } else {
      bp.className = 'breach-panel safe';
      bp.innerHTML = `✓ NOT FOUND IN BREACH DATABASE<br><br>No known exposures detected via HaveIBeenPwned.<br>Password hash checked using k-anonymity model — your actual password was never transmitted.`;
    }
  } catch(e) {
    bp.className = 'breach-panel loading';
    bp.innerHTML = `⚠ Could not reach breach API. Check your connection.`;
  }

  btn.disabled = false;
  txt.textContent = '▶ ANALYZE & CHECK BREACH DATABASE';
});

updateUI('');