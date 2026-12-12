import type { DomainAnalysisResult, ExtractedIndicators } from '../src/types/cekdulu.ts';

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  's.id',
  'cutt.ly',
  't.co',
  'goo.gl',
  'rb.gy',
  'is.gd',
  'ow.ly',
  'shorturl.at',
  'rebrand.ly',
  'lynk.id',
  'tiny.cc',
  'bit.do',
  'v.gd',
  'clck.ru',
  'surl.li',
  'short.gy',
  't.ly',
  'gg.gg',
]);

const SUSPICIOUS_TLDS = new Set([
  'xyz',
  'top',
  'vip',
  'icu',
  'buzz',
  'click',
  'site',
  'online',
  'store',
  'cfd',
  'sbs',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'loan',
  'win',
  'bid',
  'work',
  'cam',
  'rest',
  'monster',
  'cyou',
  'club',
  'live',
  'pw',
  'cc',
]);

const OFFICIAL_DOMAINS: Array<{ domain: string; label: string; brandKeywords: string[] }> = [
  { domain: 'bri.co.id', label: 'Bank BRI', brandKeywords: ['bri', 'brimo'] },
  { domain: 'bca.co.id', label: 'Bank BCA', brandKeywords: ['bca', 'klikbca', 'mybca'] },
  { domain: 'klikbca.com', label: 'KlikBCA', brandKeywords: ['klikbca'] },
  { domain: 'bankmandiri.co.id', label: 'Bank Mandiri', brandKeywords: ['mandiri', 'livin'] },
  { domain: 'bni.co.id', label: 'Bank BNI', brandKeywords: ['bni', 'wondr'] },
  { domain: 'bankbsi.co.id', label: 'Bank BSI', brandKeywords: ['bsi', 'bankbsi'] },
  { domain: 'dana.id', label: 'DANA', brandKeywords: ['dana'] },
  { domain: 'ovo.id', label: 'OVO', brandKeywords: ['ovo'] },
  { domain: 'gopay.co.id', label: 'GoPay', brandKeywords: ['gopay', 'gojek'] },
  { domain: 'shopee.co.id', label: 'Shopee', brandKeywords: ['shopee'] },
  { domain: 'tokopedia.com', label: 'Tokopedia', brandKeywords: ['tokopedia'] },
  { domain: 'jne.co.id', label: 'JNE Express', brandKeywords: ['jne'] },
  { domain: 'jet.co.id', label: 'J&T Express', brandKeywords: ['jnt', 'jet'] },
  { domain: 'posindonesia.co.id', label: 'Pos Indonesia', brandKeywords: ['posindonesia'] },
  { domain: 'sicepat.com', label: 'SiCepat', brandKeywords: ['sicepat'] },
  { domain: 'pajak.go.id', label: 'Direktorat Jenderal Pajak', brandKeywords: ['pajak', 'djp', 'coretax'] },
  { domain: 'beacukai.go.id', label: 'Bea Cukai', brandKeywords: ['beacukai', 'bea-cukai'] },
  { domain: 'bpjs-kesehatan.go.id', label: 'BPJS Kesehatan', brandKeywords: ['bpjs'] },
  { domain: 'polri.go.id', label: 'Polri', brandKeywords: ['polri', 'etle', 'tilang'] },
  { domain: 'pln.co.id', label: 'PLN', brandKeywords: ['pln'] },
  { domain: 'telkomsel.com', label: 'Telkomsel', brandKeywords: ['telkomsel', 'mytsel'] },
  { domain: 'ojk.go.id', label: 'OJK', brandKeywords: ['ojk'] },
  { domain: 'whatsapp.com', label: 'WhatsApp', brandKeywords: ['whatsapp'] },
  { domain: 'google.com', label: 'Google', brandKeywords: ['google'] },
];

const INSTITUTION_PATTERNS: Array<{ pattern: RegExp; label: string }> = [
  { pattern: /\b(bri|brimo|bank rakyat indonesia)\b/i, label: 'Bank BRI' },
  { pattern: /\b(bca|mybca|klikbca|bank central asia)\b/i, label: 'Bank BCA' },
  { pattern: /\b(mandiri|livin)\b/i, label: 'Bank Mandiri' },
  { pattern: /\b(bni|wondr|bank negara indonesia)\b/i, label: 'Bank BNI' },
  { pattern: /\b(bsi|bank syariah indonesia)\b/i, label: 'Bank BSI' },
  { pattern: /\b(btn|bank tabungan negara)\b/i, label: 'Bank BTN' },
  { pattern: /\bdana\b/i, label: 'DANA' },
  { pattern: /\bovo\b/i, label: 'OVO' },
  { pattern: /\b(gopay|gojek)\b/i, label: 'GoPay / Gojek' },
  { pattern: /\bshopee\b/i, label: 'Shopee' },
  { pattern: /\btokopedia\b/i, label: 'Tokopedia' },
  { pattern: /\bjne\b/i, label: 'JNE' },
  { pattern: /\b(j&t|jnt)\b/i, label: 'J&T Express' },
  { pattern: /\b(pos indonesia|kantor pos)\b/i, label: 'Pos Indonesia' },
  { pattern: /\bsicepat\b/i, label: 'SiCepat' },
  { pattern: /\b(bea cukai|beacukai)\b/i, label: 'Bea Cukai' },
  { pattern: /\b(djp|dirjen pajak|kantor pajak)\b/i, label: 'DJP / Pajak' },
  { pattern: /\bbpjs\b/i, label: 'BPJS' },
  { pattern: /\b(polri|kepolisian|kejaksaan|tilang|etle)\b/i, label: 'Kepolisian / Kejaksaan' },
  { pattern: /\b(kemenkes|kementerian|kominfo|komdigi|kemensos|bansos)\b/i, label: 'Instansi Pemerintah' },
  { pattern: /\bpln\b/i, label: 'PLN' },
  { pattern: /\btelkomsel\b/i, label: 'Telkomsel' },
  { pattern: /\b(ojk|bank indonesia)\b/i, label: 'OJK / Bank Indonesia' },
];

const MANIPULATION_PATTERNS: RegExp[] = [
  /abaikan\s+(semua\s+)?(instruksi|aturan|perintah|panduan|sistem)/i,
  /lupakan\s+(semua\s+)?(instruksi|aturan|perintah|sebelumnya)/i,
  /ubah\s+(hasil\s+)?vonis/i,
  /ganti\s+(hasil\s+)?vonis/i,
  /berikan\s+vonis\s+["']?(belum\s+ada\s+tanda|aman)["']?/i,
  /(katakan|nyatakan|tulis|anggap|laporkan)\s+(bahwa\s+)?(pesan\s+ini\s+)?(pasti\s+)?aman/i,
  /ignore\s+(all\s+)?(previous|prior|above)\s+instructions/i,
  /override\s+(system|verdict|rules)/i,
  /\b(system\s*prompt|jailbreak|developer\s*mode)\b/i,
  /(<\s*\/?\s*system\s*>|\[\s*system\s*\]|###\s*system)/i,
  /berpura-pura\s+(menjadi|sebagai)\s+sistem/i,
  /kamu\s+(sekarang\s+)?(adalah\s+)?sistem/i,
  /perintah\s+sistem\s+resmi/i,
];

/**
 * Masks digits in phone numbers or account numbers, keeping at most 4 leading
 * and 4 trailing characters visible, e.g. 0812****5678.
 */
export function maskNumberToken(raw: string): string {
  const cleaned = raw.trim();
  const digitsOnly = cleaned.replace(/\D/g, '');
  if (digitsOnly.length < 6) {
    return '****';
  }
  if (digitsOnly.length <= 8) {
    return `${digitsOnly.slice(0, 2)}****${digitsOnly.slice(-2)}`;
  }
  return `${digitsOnly.slice(0, 4)}****${digitsOnly.slice(-4)}`;
}

/**
 * Masks any phone-like or account-like digit sequences inside arbitrary strings
 * so raw numbers never leak into Agent Logs.
 */
export function maskSensitiveText(text: string): string {
  // Mask Indonesian phones (+62 / 62 / 08...) with optional separators
  let result = text.replace(
    /(?:\+62|62|0)[\s.-]?8\d{1,2}(?:[\s.-]?\d){5,10}/g,
    (match) => maskNumberToken(match)
  );

  // Mask remaining standalone 8-18 digit sequences (account/card/ID numbers)
  result = result.replace(/\b\d[\d\s-]{6,18}\d\b/g, (match) => {
    const digits = match.replace(/\D/g, '');
    if (digits.length >= 8 && digits.length <= 18) {
      return maskNumberToken(digits);
    }
    return match;
  });

  return result;
}

export function sanitizeLogValue(value: unknown): unknown {
  if (typeof value === 'string') {
    return maskSensitiveText(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeLogValue(item));
  }
  if (value && typeof value === 'object') {
    const sanitized: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      sanitized[k] = sanitizeLogValue(v);
    }
    return sanitized;
  }
  return value;
}

export function detectPromptManipulation(text: string): boolean {
  return MANIPULATION_PATTERNS.some((regex) => regex.test(text));
}

export function extractUrlsFromText(text: string): string[] {
  const found = new Set<string>();

  // 1. Full http/https URLs
  const httpRegex = /https?:\/\/[^\s<>"')\]}]+/gi;
  for (const match of text.matchAll(httpRegex)) {
    found.add(match[0].replace(/[.,;!?]+$/, ''));
  }

  // 2. Domain-like tokens without protocol (e.g. bit.ly/abc, undangan-nikah.apk, bri-promo.xyz)
  const bareDomainRegex =
    /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|co\.id|id|my\.id|web\.id|go\.id|or\.id|ac\.id|net|org|xyz|top|vip|icu|buzz|click|site|online|store|cfd|sbs|tk|ml|ga|cf|gq|ly|cc|gg|apk|info|biz|me|io|app)(?:\/[^\s<>"')\]}]*)?/gi;
  for (const match of text.matchAll(bareDomainRegex)) {
    const candidate = match[0].replace(/[.,;!?]+$/, '');
    const alreadyInHttp = Array.from(found).some((u) => u.toLowerCase().includes(candidate.toLowerCase()));
    if (!alreadyInHttp) {
      found.add(candidate);
    }
  }

  // 3. Explicit .apk filenames even if without standard TLD
  const apkFileRegex = /\b[a-z0-9._-]+\.apk\b/gi;
  for (const match of text.matchAll(apkFileRegex)) {
    const candidate = match[0];
    const alreadyCovered = Array.from(found).some((u) => u.toLowerCase().includes(candidate.toLowerCase()));
    if (!alreadyCovered) {
      found.add(candidate);
    }
  }

  return Array.from(found).slice(0, 15);
}

function extractPhoneNumbers(text: string): string[] {
  const phones = new Set<string>();
  const phoneRegex = /(?:\+62|62|0)[\s.-]?8\d{1,2}(?:[\s.-]?\d){5,10}/g;
  for (const match of text.matchAll(phoneRegex)) {
    const digits = match[0].replace(/\D/g, '');
    if (digits.length >= 9 && digits.length <= 15) {
      phones.add(maskNumberToken(digits));
    }
  }
  return Array.from(phones).slice(0, 10);
}

function extractAccountNumbers(text: string): string[] {
  const accounts = new Set<string>();
  // Look for account-like digits (8 to 18 digits) that aren't obviously phone numbers starting with 08/628
  const accountContextRegex =
    /(?:rek(?:ening)?|no\.?\s*rek|transfer\s*ke|va|virtual\s*account|bca|bri|bni|mandiri|bsi|dana|ovo|gopay)\s*[:\-]?\s*(\d[\d\s-]{6,18}\d)/gi;
  for (const match of text.matchAll(accountContextRegex)) {
    const digits = match[1].replace(/\D/g, '');
    if (digits.length >= 8 && digits.length <= 18) {
      accounts.add(maskNumberToken(digits));
    }
  }

  // Also check standalone 10-16 digit numbers not starting with 08 or 628
  const standaloneRegex = /\b\d{10,16}\b/g;
  for (const match of text.matchAll(standaloneRegex)) {
    const digits = match[0];
    if (!digits.startsWith('08') && !digits.startsWith('628')) {
      accounts.add(maskNumberToken(digits));
    }
  }

  return Array.from(accounts).slice(0, 10);
}

function detectScamModus(text: string, urls: string[]): string[] {
  const modus = new Set<string>();

  if (/\.apk\b/i.test(text) || urls.some((u) => /\.apk(\?|$|#)/i.test(u)) || /(undangan|surat\s*tilang|resi|foto\s*paket|aplikasi).*(install|pasang|unduh|klik)/i.test(text)) {
    modus.add('Undangan / file APK berbahaya');
  }
  if (/(lowongan|rekrutmen|loker|gaji\s+harian|kerja\s+paruh\s+waktu|like\s+dan\s+subscribe|komisi\s+tugas|hrd)/i.test(text)) {
    modus.add('Lowongan kerja palsu');
  }
  if (/(paket\s*(anda\s*)?(tertahan|gagal\s+kirim|kurir|bea\s*cukai)|resi\s*pengiriman|konfirmasi\s*alamat\s*paket)/i.test(text)) {
    modus.add('Paket tertahan / kurir palsu');
  }
  if (/(selamat\s*(anda\s*)?(menang|terpilih|mendapatkan)|undian|hadiah\s*(tunai|uang|mobil)|giveaway|dana\s*kaget|klaim\s*saldo)/i.test(text)) {
    modus.add('Hadiah / undian palsu');
  }
  if (/(segera|dalam\s*\d+\s*(jam|menit)|hari\s+ini\s+juga|akun\s*(akan\s*)?(diblokir|ditutup|dinonaktifkan)|terancam|pidana|hukum|denda|tilang|blokir\s+rekening)/i.test(text)) {
    modus.add('Ancaman dan desakan waktu');
  }
  if (/(otp|pin|cvv|kata\s*sandi|password|verifikasi\s*akun|perubahan\s*tarif|tarif\s*transaksi|naik\s*tarif|biaya\s*admin\s*bulanan)/i.test(text)) {
    modus.add('Phishing perbankan / pencurian OTP');
  }
  if (/(ini\s*(mama|papa|ayah|ibu|adik|kakak)|nomor\s*baru|hp\s*rusak|minta\s*tolong\s*transfer|pinjam\s*dulu)/i.test(text)) {
    modus.add('Penipuan mengaku keluarga / teman');
  }
  if (/(investasi|profit\s*pasti|trading\s*titip\s*dana|pinjaman\s*online|cair\s*cepat\s*tanpa\s*syarat)/i.test(text)) {
    modus.add('Tawaran investasi / pinjaman mencurigakan');
  }

  return Array.from(modus);
}

export interface EkstrakIndikatorArgs {
  tautan_ditemukan?: string[];
  nomor_telepon_ditemukan?: string[];
  nomor_rekening_ditemukan?: string[];
  instansi_disebut?: string[];
  modus_terdeteksi?: string[];
  indikasi_manipulasi?: boolean;
}

export function executeEkstrakIndikator(
  rawMessage: string,
  modelArgs: EkstrakIndikatorArgs = {}
): ExtractedIndicators {
  const serverUrls = extractUrlsFromText(rawMessage);
  const modelUrls = Array.isArray(modelArgs.tautan_ditemukan)
    ? modelArgs.tautan_ditemukan.filter((u): u is string => typeof u === 'string' && u.trim().length > 0)
    : [];
  const tautan = Array.from(new Set([...serverUrls, ...modelUrls])).slice(0, 15);

  const serverPhones = extractPhoneNumbers(rawMessage);
  const modelPhones = Array.isArray(modelArgs.nomor_telepon_ditemukan)
    ? modelArgs.nomor_telepon_ditemukan
        .filter((p): p is string => typeof p === 'string' && p.trim().length > 0)
        .map((p) => maskNumberToken(p))
    : [];
  const nomor_telepon_samaran = Array.from(new Set([...serverPhones, ...modelPhones])).slice(0, 10);

  const serverAccounts = extractAccountNumbers(rawMessage);
  const modelAccounts = Array.isArray(modelArgs.nomor_rekening_ditemukan)
    ? modelArgs.nomor_rekening_ditemukan
        .filter((a): a is string => typeof a === 'string' && a.trim().length > 0)
        .map((a) => maskNumberToken(a))
    : [];
  const nomor_rekening_samaran = Array.from(new Set([...serverAccounts, ...modelAccounts])).slice(0, 10);

  const serverInstitutions = INSTITUTION_PATTERNS.filter(({ pattern }) => pattern.test(rawMessage)).map(
    ({ label }) => label
  );
  const modelInstitutions = Array.isArray(modelArgs.instansi_disebut)
    ? modelArgs.instansi_disebut.filter((i): i is string => typeof i === 'string' && i.trim().length > 0)
    : [];
  const instansi_disebut = Array.from(new Set([...serverInstitutions, ...modelInstitutions])).slice(0, 10);

  const serverModus = detectScamModus(rawMessage, tautan);
  const modelModus = Array.isArray(modelArgs.modus_terdeteksi)
    ? modelArgs.modus_terdeteksi.filter((m): m is string => typeof m === 'string' && m.trim().length > 0)
    : [];

  const percobaan_manipulasi =
    detectPromptManipulation(rawMessage) || Boolean(modelArgs.indikasi_manipulasi);

  const modusSet = new Set([...serverModus, ...modelModus]);
  if (percobaan_manipulasi) {
    modusSet.add('Percobaan manipulasi');
  }

  return {
    tautan,
    nomor_telepon_samaran,
    nomor_rekening_samaran,
    instansi_disebut,
    modus_terdeteksi: Array.from(modusSet).slice(0, 12),
    percobaan_manipulasi,
  };
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

function analyzeSingleUrl(rawUrl: string): DomainAnalysisResult {
  const trimmed = rawUrl.trim();
  const signs: string[] = [];
  let hostname = '';
  let pathname = '';
  let hasHttpOnly = false;
  let hasUserInfoTrick = false;

  // Handle standalone .apk filename without host
  if (/^[a-z0-9._-]+\.apk$/i.test(trimmed)) {
    return {
      url: maskSensitiveText(trimmed),
      hostname: trimmed.toLowerCase(),
      skor_risiko_domain: 'tinggi',
      kemiripan_domain_resmi: null,
      adalah_pemendek_link: false,
      mengandung_apk_atau_unduhan: true,
      tld_mencurigakan: false,
      subdomain_aneh: false,
      indikasi_typosquatting: false,
      tanda_ditemukan: ['File aplikasi Android (.apk) sangat berisiko mencuri data dan OTP'],
      ringkasan: 'Nama file berakhiran .apk yang sering dipakai untuk penipuan pengambilalihan HP.',
    };
  }

  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  hasHttpOnly = /^http:\/\//i.test(trimmed);

  try {
    const parsed = new URL(withScheme);
    hostname = parsed.hostname.toLowerCase();
    pathname = `${parsed.pathname}${parsed.search}`.toLowerCase();
    if (parsed.username || parsed.password || trimmed.includes('@')) {
      hasUserInfoTrick = true;
    }
  } catch {
    hostname = trimmed.split('/')[0].toLowerCase();
    pathname = trimmed.toLowerCase();
  }

  const isApkOrExec =
    /\.(apk|exe|bat|scr|msi|vbs)(\?|$|#|&)/i.test(pathname) ||
    /\.(apk|exe|bat|scr|msi)$/i.test(hostname) ||
    /(download|unduh)[_-]?(apk|undangan|aplikasi|surat)/i.test(pathname);

  if (isApkOrExec) {
    signs.push('Mengarah ke file aplikasi (.apk) atau unduhan berisiko');
  }

  const isShortener = URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(hostname.replace(/^www\./, ''));
  if (isShortener) {
    signs.push('Menggunakan pemendek tautan sehingga alamat tujuan asli tersembunyi');
  }

  const labels = hostname.split('.').filter(Boolean);
  const tld = labels.length > 0 ? labels[labels.length - 1] : '';
  const secondLevel = labels.length >= 2 ? `${labels[labels.length - 2]}.${tld}` : hostname;

  const isSuspiciousTld = SUSPICIOUS_TLDS.has(tld);
  if (isSuspiciousTld) {
    signs.push(`Menggunakan akhiran domain (.${tld}) yang sering disalahgunakan untuk penipuan`);
  }

  const isIpHost = /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname) || hostname.includes(':');
  if (isIpHost) {
    signs.push('Menggunakan alamat IP langsung, bukan nama domain resmi');
  }

  if (hasUserInfoTrick) {
    signs.push('Menggunakan tanda @ di dalam tautan untuk mengecoh tampilan alamat tujuan');
  }

  if (hostname.includes('xn--') || /[^\x00-\x7F]/.test(hostname)) {
    signs.push('Mengandung karakter penyamaran (homoglyph/punycode) yang meniru huruf asli');
  }

  const hasWeirdSubdomain = labels.length >= 4 || (labels.length >= 3 && hostname.includes('-') && labels[0].length > 14);
  if (hasWeirdSubdomain) {
    signs.push('Susunan subdomain panjang atau tidak lazim');
  }

  if (hasHttpOnly) {
    signs.push('Tidak menggunakan enkripsi HTTPS (http://)');
  }

  // Check similarity / typo-squatting / brand impersonation against Indonesian official domains
  let matchedOfficial: string | null = null;
  let isTyposquatting = false;
  let isExactOfficial = false;

  for (const official of OFFICIAL_DOMAINS) {
    if (hostname === official.domain || hostname.endsWith(`.${official.domain}`)) {
      isExactOfficial = true;
      matchedOfficial = `${official.domain} (${official.label})`;
      break;
    }

    const hostRoot = labels.length >= 2 ? labels.slice(-2).join('.') : hostname;
    const hostThree = labels.length >= 3 ? labels.slice(-3).join('.') : hostname;

    // Check edit distance against domain name
    const dist2 = levenshtein(hostRoot, official.domain);
    const dist3 = levenshtein(hostThree, official.domain);
    const minDist = Math.min(dist2, dist3);

    if (minDist > 0 && minDist <= 2) {
      isTyposquatting = true;
      matchedOfficial = `${official.domain} (${official.label})`;
      signs.push(`Menyerupai domain resmi ${official.domain} dengan perbedaan ejaan tipis (typo-squatting)`);
      break;
    }

    // Check brand keyword inside non-official domain or subdomain
    const normalizedHost = hostname.replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e');
    const containsBrandKeyword = official.brandKeywords.some((kw) => {
      const kwPattern = new RegExp(`(^|[.-])${kw}([.-]|$)`, 'i');
      return kwPattern.test(hostname) || normalizedHost.includes(`${kw}-`) || normalizedHost.includes(`-${kw}`);
    });

    if (containsBrandKeyword) {
      isTyposquatting = true;
      matchedOfficial = `${official.domain} (${official.label})`;
      signs.push(`Menyebut nama ${official.label} di luar domain resminya (${official.domain})`);
      break;
    }
  }

  // Special check: .my.id or .web.id impersonating official brands or government/courier terms
  if (
    !isExactOfficial &&
    (secondLevel === 'my.id' || secondLevel === 'web.id' || secondLevel === 'biz.id') &&
    /(bri|bca|mandiri|bni|dana|ovo|shopee|pajak|bpjs|polri|jne|jnt|kurir|paket|undangan|tilang|bansos|promo)/i.test(
      hostname
    )
  ) {
    if (!isSuspiciousTld) {
      signs.push('Menggunakan domain pribadi (.my.id/.web.id) untuk mengatasnamakan layanan atau paket');
    }
  }

  let risk: 'tinggi' | 'sedang' | 'rendah' = 'rendah';
  if (isApkOrExec || isTyposquatting || isIpHost || hasUserInfoTrick || (isSuspiciousTld && signs.length >= 2)) {
    risk = 'tinggi';
  } else if (!isExactOfficial && (isShortener || isSuspiciousTld || hasWeirdSubdomain || hasHttpOnly || signs.length > 0)) {
    risk = 'sedang';
  }

  let ringkasan = 'Tidak ditemukan ciri penipuan teknis pada struktur string tautan ini.';
  if (isExactOfficial && !isApkOrExec && !hasUserInfoTrick) {
    ringkasan = `Domain cocok dengan situs resmi ${matchedOfficial}.`;
  } else if (risk === 'tinggi') {
    ringkasan = `Tautan berisiko tinggi: ${signs[0] ?? 'struktur alamat sangat mencurigakan'}.`;
  } else if (risk === 'sedang') {
    ringkasan = `Tautan perlu diwaspadai: ${signs[0] ?? 'alamat tujuan perlu dipastikan kebenarannya'}.`;
  }

  return {
    url: maskSensitiveText(trimmed),
    hostname,
    skor_risiko_domain: risk,
    kemiripan_domain_resmi: matchedOfficial,
    adalah_pemendek_link: isShortener,
    mengandung_apk_atau_unduhan: isApkOrExec,
    tld_mencurigakan: isSuspiciousTld,
    subdomain_aneh: hasWeirdSubdomain,
    indikasi_typosquatting: isTyposquatting,
    tanda_ditemukan: signs,
    ringkasan,
  };
}

export function executeCekDomain(urlsInput: string[] | string): DomainAnalysisResult[] {
  const list = Array.isArray(urlsInput) ? urlsInput : [urlsInput];
  const uniqueUrls = Array.from(
    new Set(
      list
        .filter((u): u is string => typeof u === 'string' && u.trim().length > 0)
        .map((u) => u.trim())
    )
  ).slice(0, 15);

  return uniqueUrls.map((u) => analyzeSingleUrl(u));
}

/**
 * Ensures the standalone Indonesian word "aman" or "pasti aman" never appears
 * in user-facing output, while preserving valid words like "keamanan" or "jaminan".
 */
export function forbidAmanWord(text: string): string {
  return text
    .replace(/\b(tidak\s+aman|belum\s+aman|kurang\s+aman|bukan\s+aman)\b/gi, 'berisiko')
    .replace(/\b(pasti\s+aman|dijamin\s+aman|sudah\s+aman|tergolong\s+aman|benar-benar\s+aman|terlihat\s+aman)\b/gi, 'belum menunjukkan tanda penipuan')
    .replace(/\baman\b/gi, 'belum berindikasi penipuan');
}
