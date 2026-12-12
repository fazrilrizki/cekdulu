export type Verdict = 'Bahaya' | 'Curiga' | 'Belum ada tanda';

export type CheckSource = 'teks' | 'gambar' | 'teks_dan_gambar';

export interface DomainAnalysisResult {
  url: string;
  hostname: string;
  skor_risiko_domain: 'tinggi' | 'sedang' | 'rendah';
  kemiripan_domain_resmi: string | null;
  adalah_pemendek_link: boolean;
  mengandung_apk_atau_unduhan: boolean;
  tld_mencurigakan: boolean;
  subdomain_aneh: boolean;
  indikasi_typosquatting: boolean;
  tanda_ditemukan: string[];
  ringkasan: string;
}

export interface ExtractedIndicators {
  tautan: string[];
  nomor_telepon_samaran: string[];
  nomor_rekening_samaran: string[];
  instansi_disebut: string[];
  modus_terdeteksi: string[];
  percobaan_manipulasi: boolean;
}

export interface AgentLogEntry {
  id: string;
  tool: 'ekstrak_indikator' | 'cek_domain';
  input: Record<string, unknown>;
  output: Record<string, unknown>;
  durasi_ms: number;
}

export interface CekPesanResponse {
  vonis: Verdict;
  alasan: string[];
  langkah_disarankan: string[];
  pesan_peringatan: string;
  indikator: ExtractedIndicators;
  analisis_domain: DomainAnalysisResult[];
  log_agent: AgentLogEntry[];
  catatan_keamanan: string;
  sumber_pemeriksaan?: CheckSource;
}

export interface ApiErrorResponse {
  error: string;
  code?: string;
  retryAfterSeconds?: number;
}
