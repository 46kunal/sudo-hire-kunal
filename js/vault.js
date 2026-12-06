// The flag itself is never stored here, only its SHA-256.
const FLAG_SHA256 = '78d093cf377071c1e08359c30d7f6bc6326c6106ff8c2dee0e18b4fd5b9230e0';

async function sha256hex(s) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
}

const form = document.getElementById('vault-form');
const msg = document.getElementById('vault-msg');
let tries = 0;

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  const guess = form.flag.value.trim();
  if (!guess) return;
  if ((await sha256hex(guess)) === FLAG_SHA256) {
    document.getElementById('vault-locked').hidden = true;
    document.getElementById('vault-open').hidden = false;
    document.getElementById('vault-title').textContent = '🔓 Unlocked';
    console.log('%c🏴 flag captured', 'color:#46c79f;font-weight:700');
    return;
  }
  tries++;
  msg.textContent = tries < 3
    ? `✗ access denied (attempt ${tries})`
    : `✗ access denied (attempt ${tries}). Hint: three parts, format flag{...}. See robots.txt.`;
  form.flag.select();
});
