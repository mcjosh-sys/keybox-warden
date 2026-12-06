# Minimal DER/X.509 reader for Integrity Keybox Guard (POSIX/busybox awk).
# Input: hex bytes as printed by `od -An -tx1 -v`.
# MODE=cert -> one TAB-separated line:
#   notBefore notAfter serial pubkey subjectHex issuerHex subjectText issuerText
#   (times normalized to YYYYMMDDHHMMSS UTC; serial = lowercase hex, no leading 0s;
#    pubkey = "ec:<point hex>" or "rsa:<modulus hex>")
# MODE=key  -> "ec:<point hex>" | "rsa:<modulus hex>" | "none"
#   KEYTYPE=EC (SEC1) | RSA (PKCS#1) | PKCS8
# Prints "ERR <why>" on malformed input.
BEGIN { H = "0123456789abcdef"; n = 0 }
{ for (i = 1; i <= NF; i++) b[++n] = $i }

function hv(c) { return index(H, c) - 1 }
function bv(p) { return hv(substr(b[p], 1, 1)) * 16 + hv(substr(b[p], 2, 1)) }
# Parse TLV header at p: sets T (tag hex) and L (length); returns content start.
function hdr(p,    f, k, j) {
  if (p > n) { T = ""; L = 0; return n + 1 }
  T = b[p]; f = bv(p + 1)
  if (f < 128) { L = f; return p + 2 }
  k = f - 128; L = 0
  for (j = 0; j < k; j++) L = L * 256 + bv(p + 2 + j)
  return p + 2 + k
}
function hexs(p, l,    s, j) { s = ""; for (j = 0; j < l; j++) s = s b[p + j]; return s }
function str(p, l,    s, j, c) {
  s = ""
  for (j = 0; j < l; j++) { c = bv(p + j); s = s ((c >= 32 && c < 127) ? sprintf("%c", c) : "?") }
  return s
}
function strip0(h) { sub(/^0+/, "", h); return (h == "" ? "0" : h) }
function oidname(h) {
  if (h == "550403") return "CN"; if (h == "55040a") return "O"; if (h == "55040b") return "OU"
  if (h == "550405") return "serialNumber"; if (h == "550406") return "C"; if (h == "55040c") return "T"
  if (h == "550407") return "L"; if (h == "550408") return "ST"
  return h
}
function name(p, l,    e, s, q, r, ae, v, v2, o, out) {
  e = p + l; out = ""
  while (p < e) {
    q = hdr(p); s = q + L; if (s <= p) break
    while (q < s) {
      r = hdr(q); ae = r + L; if (ae <= q) break
      v = hdr(r); o = hexs(v, L); v += L
      v2 = hdr(v)
      out = out (out == "" ? "" : ", ") oidname(o) "=" str(v2, L)
      q = ae
    }
    p = s
  }
  gsub(/\t/, " ", out)
  return out
}
function tm(p, l, tag,    s, y) {
  s = str(p, l); sub(/Z$/, "", s)
  if (tag == "17") { y = substr(s, 1, 2) + 0; s = ((y < 50) ? "20" : "19") s }
  if (length(s) == 12) s = s "00"
  return substr(s, 1, 14)
}
function keybits(alg, p, l,    q) {
  if (index(alg, "2a864886f70d010101")) {   # rsaEncryption: RSAPublicKey { n, e }
    q = hdr(p); q = hdr(q)
    return "rsa:" strip0(hexs(q, L))
  }
  return "ec:" hexs(p, l)
}
function ecpriv(c, e,    p, q, r) {   # ECPrivateKey content [c, e)
  p = c
  q = hdr(p); p = q + L               # version
  q = hdr(p); p = q + L               # privateKey OCTET STRING
  while (p < e) {
    if (b[p] == "a1") { q = hdr(p); r = hdr(q); return "ec:" hexs(r + 1, L - 1) }
    q = hdr(p); p = q + L
  }
  return "none"
}
function rsapriv(c,    p, q) {        # RSAPrivateKey content
  q = hdr(c); p = q + L               # version
  q = hdr(p)
  return "rsa:" strip0(hexs(q, L))
}

END {
  if (n < 4) { print "ERR empty"; exit }
  if (MODE == "key") {
    c = hdr(1); if (T != "30") { print "ERR not a sequence"; exit }
    e = c + L
    if (KEYTYPE == "EC") { print ecpriv(c, e); exit }
    if (KEYTYPE == "RSA") { print rsapriv(c); exit }
    # PKCS#8 PrivateKeyInfo { version, AlgorithmIdentifier, OCTET STRING { key } }
    q = hdr(c); p = q + L
    q = hdr(p); alg = hexs(q, L); p = q + L
    q = hdr(p); if (T != "04") { print "none"; exit }
    ic = hdr(q); ie = ic + L
    if (index(alg, "2a864886f70d010101")) print rsapriv(ic); else print ecpriv(ic, ie)
    exit
  }
  # Certificate { TBSCertificate, sigAlg, sig }
  p = hdr(1); if (T != "30") { print "ERR not a certificate"; exit }
  p = hdr(p); if (T != "30") { print "ERR no tbsCertificate"; exit }
  if (b[p] == "a0") { q = hdr(p); p = q + L }
  q = hdr(p); if (T != "02") { print "ERR no serial"; exit }
  serial = strip0(hexs(q, L)); p = q + L
  q = hdr(p); p = q + L                                   # signature alg
  q = hdr(p); ll = L; isshex = hexs(p, q - p + ll); issstr = name(q, ll); p = q + ll
  q = hdr(p); ve = q + L
  r = hdr(q); t1 = T; nb = tm(r, L, t1); r += L
  r = hdr(r); t2 = T; na = tm(r, L, t2); p = ve
  q = hdr(p); ll = L; subjhex = hexs(p, q - p + ll); subjstr = name(q, ll); p = q + ll
  q = hdr(p)                                              # SubjectPublicKeyInfo
  r = hdr(q); alg = hexs(r, L); r += L
  r = hdr(r); if (T != "03") { print "ERR no public key"; exit }
  pub = keybits(alg, r + 1, L - 1)
  if (nb !~ /^[0-9]+$/ || na !~ /^[0-9]+$/) { print "ERR bad validity"; exit }
  printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", nb, na, serial, pub, subjhex, isshex, subjstr, issstr
}
