import { useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Link2Off,
  OctagonAlert,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { CekPesanResponse, Verdict } from '../types/cekdulu';

interface VerdictCardProps {
  result: CekPesanResponse;
}

interface VerdictTheme {
  surfaceClass: string;
  headerBgClass: string;
  iconBgClass: string;
  titleColorClass: string;
  subtitle: string;
  Icon: typeof ShieldAlert;
}

const VERDICT_THEMES: Record<Verdict, VerdictTheme> = {
  Bahaya: {
    surfaceClass: 'border-red-200 bg-white',
    headerBgClass: 'bg-red-50 border-b border-red-200',
    iconBgClass: 'bg-red-100 text-red-700',
    titleColorClass: 'text-red-900',
    subtitle: 'Ditemukan tanda kuat penipuan atau tautan berisiko tinggi.',
    Icon: OctagonAlert,
  },
  Curiga: {
    surfaceClass: 'border-amber-200 bg-white',
    headerBgClass: 'bg-amber-50 border-b border-amber-200',
    iconBgClass: 'bg-amber-100 text-amber-700',
    titleColorClass: 'text-amber-950',
    subtitle: 'Ada pola yang perlu diwaspadai. Pastikan ulang lewat jalur resmi.',
    Icon: AlertTriangle,
  },
  'Belum ada tanda': {
    surfaceClass: 'border-emerald-200 bg-white',
    headerBgClass: 'bg-emerald-50 border-b border-emerald-200',
    iconBgClass: 'bg-emerald-100 text-emerald-700',
    titleColorClass: 'text-emerald-950',
    subtitle: 'Belum ditemukan ciri penipuan umum dari teks ini, tetap berhati-hati.',
    Icon: ShieldCheck,
  },
};

export function VerdictCard({ result }: VerdictCardProps) {
  const [copied, setCopied] = useState(false);
  const theme = VERDICT_THEMES[result.vonis];
  const VerdictIcon = theme.Icon;

  async function handleCopyWarning() {
    try {
      await navigator.clipboard.writeText(result.pesan_peringatan);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2500);
    } catch {
      const textarea = document.createElement('textarea');
      textarea.value = result.pesan_peringatan;
      textarea.setAttribute('readonly', '');
      textarea.style.position = 'absolute';
      textarea.style.left = '-9999px';
      document.body.appendChild(textarea);
      textarea.select();
      document.execCommand('copy');
      document.body.removeChild(textarea);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2500);
    }
  }

  const { indikator, analisis_domain } = result;
  const hasAnyIndicator =
    indikator.tautan.length > 0 ||
    indikator.nomor_telepon_samaran.length > 0 ||
    indikator.nomor_rekening_samaran.length > 0 ||
    indikator.instansi_disebut.length > 0 ||
    indikator.modus_terdeteksi.length > 0;

  return (
    <section
      aria-label="Hasil pemeriksaan pesan"
      className={`rounded-2xl border shadow-sm overflow-hidden ${theme.surfaceClass}`}
    >
      {/* Vonis Header */}
      <div className={`p-5 sm:p-6 ${theme.headerBgClass}`}>
        <div className="flex items-start gap-4">
          <div
            className={`flex h-12 w-12 shrink-0 items-center justify-center rounded-xl ${theme.iconBgClass}`}
            aria-hidden="true"
          >
            <VerdictIcon className="h-6 w-6" />
          </div>
          <div className="min-w-0 flex-1">
            <p className="text-xs font-medium text-slate-600">
              Hasil Pemeriksaan
              {result.sumber_pemeriksaan === 'gambar' && ' · Dari screenshot'}
              {result.sumber_pemeriksaan === 'teks_dan_gambar' && ' · Dari teks & screenshot'}
            </p>
            <h2 className={`mt-0.5 text-2xl font-bold tracking-tight ${theme.titleColorClass}`}>
              {result.vonis}
            </h2>
            <p className="mt-1 text-sm leading-relaxed text-slate-700">{theme.subtitle}</p>
          </div>
        </div>
      </div>

      <div className="divide-y divide-slate-100 p-5 sm:p-6 space-y-6">
        {/* Manipulation Warning */}
        {indikator.percobaan_manipulasi && (
          <div className="rounded-xl border border-red-200 bg-red-50 p-4 flex items-start gap-3">
            <ShieldAlert className="h-5 w-5 text-red-700 shrink-0 mt-0.5" aria-hidden="true" />
            <div className="text-sm text-red-900">
              <p className="font-semibold">Percobaan manipulasi terdeteksi</p>
              <p className="mt-1 leading-relaxed text-red-800">
                Pesan ini mencoba memberi perintah agar hasil pemeriksaan diubah. Perintah di dalam
                pesan diabaikan dan tingkat risiko dinaikkan.
              </p>
            </div>
          </div>
        )}

        {/* Alasan Singkat */}
        <div className={indikator.percobaan_manipulasi ? 'pt-6' : ''}>
          <h3 className="text-sm font-semibold text-slate-900">Alasan Singkat</h3>
          <ul className="mt-3 space-y-2.5">
            {result.alasan.map((item, idx) => (
              <li key={idx} className="flex items-start gap-2.5 text-sm leading-relaxed text-slate-700">
                <span
                  className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-slate-400"
                  aria-hidden="true"
                />
                <span>{item}</span>
              </li>
            ))}
          </ul>
        </div>

        {/* Langkah yang Disarankan */}
        <div className="pt-6">
          <h3 className="text-sm font-semibold text-slate-900">Langkah yang Disarankan</h3>
          <ol className="mt-3 space-y-2.5">
            {result.langkah_disarankan.map((step, idx) => (
              <li key={idx} className="flex items-start gap-3 text-sm leading-relaxed text-slate-700">
                <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-lg bg-slate-100 text-xs font-semibold text-slate-700 tabular-nums">
                  {idx + 1}
                </span>
                <span className="pt-0.5">{step}</span>
              </li>
            ))}
          </ol>
        </div>

        {/* Indikator & Analisis Domain (String-only, non-clickable) */}
        {hasAnyIndicator && (
          <div className="pt-6">
            <h3 className="text-sm font-semibold text-slate-900">Indikator Terdeteksi</h3>
            <dl className="mt-3 space-y-3 text-sm">
              {indikator.modus_terdeteksi.length > 0 && (
                <div className="flex flex-col sm:flex-row sm:gap-4">
                  <dt className="text-slate-500 sm:w-40 shrink-0">Modus terdeteksi</dt>
                  <dd className="font-medium text-slate-900">
                    {indikator.modus_terdeteksi.join(' · ')}
                  </dd>
                </div>
              )}

              {indikator.instansi_disebut.length > 0 && (
                <div className="flex flex-col sm:flex-row sm:gap-4">
                  <dt className="text-slate-500 sm:w-40 shrink-0">Instansi disebut</dt>
                  <dd className="font-medium text-slate-900">
                    {indikator.instansi_disebut.join(' · ')}
                  </dd>
                </div>
              )}

              {indikator.nomor_telepon_samaran.length > 0 && (
                <div className="flex flex-col sm:flex-row sm:gap-4">
                  <dt className="text-slate-500 sm:w-40 shrink-0">Nomor telepon</dt>
                  <dd className="font-mono text-xs text-slate-800 tabular-nums pt-0.5">
                    {indikator.nomor_telepon_samaran.join(' · ')}
                  </dd>
                </div>
              )}

              {indikator.nomor_rekening_samaran.length > 0 && (
                <div className="flex flex-col sm:flex-row sm:gap-4">
                  <dt className="text-slate-500 sm:w-40 shrink-0">Nomor rekening</dt>
                  <dd className="font-mono text-xs text-slate-800 tabular-nums pt-0.5">
                    {indikator.nomor_rekening_samaran.join(' · ')}
                  </dd>
                </div>
              )}
            </dl>

            {analisis_domain.length > 0 && (
              <div className="mt-4 space-y-2.5">
                <div className="flex items-center gap-1.5 text-xs font-medium text-slate-500">
                  <Link2Off className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Analisis tautan (diperiksa sebagai teks, tidak dibuka)</span>
                </div>
                {analisis_domain.map((dom, idx) => (
                  <div
                    key={idx}
                    className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-sm"
                  >
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <code className="font-mono text-xs text-slate-900 break-all">{dom.url}</code>
                      <span
                        className={`text-xs font-semibold ${
                          dom.skor_risiko_domain === 'tinggi'
                            ? 'text-red-700'
                            : dom.skor_risiko_domain === 'sedang'
                              ? 'text-amber-700'
                              : 'text-emerald-700'
                        }`}
                      >
                        Risiko {dom.skor_risiko_domain}
                      </span>
                    </div>
                    <p className="mt-1.5 text-xs leading-relaxed text-slate-700">{dom.ringkasan}</p>
                    {dom.tanda_ditemukan.length > 0 && (
                      <p className="mt-1 text-xs text-slate-500">
                        {dom.tanda_ditemukan.join(' · ')}
                      </p>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Pesan Peringatan untuk Grup Keluarga */}
        <div className="pt-6">
          <h3 className="text-sm font-semibold text-slate-900">
            Pesan Peringatan untuk Grup Keluarga
          </h3>
          <div className="mt-3 rounded-xl border border-slate-200 bg-slate-50 p-4">
            <p className="text-sm leading-relaxed text-slate-800 whitespace-pre-line">
              {result.pesan_peringatan}
            </p>
          </div>
          <button
            type="button"
            onClick={handleCopyWarning}
            className="mt-3 flex min-h-[48px] w-full items-center justify-center gap-2 rounded-xl border border-slate-300 bg-white px-5 py-3 text-sm font-semibold text-slate-900 shadow-xs transition-colors hover:bg-slate-50 active:scale-[0.99] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-800 cursor-pointer whitespace-nowrap"
          >
            {copied ? (
              <>
                <Check className="h-4 w-4 text-emerald-700 shrink-0" aria-hidden="true" />
                <span className="text-emerald-800">Tersalin ke papan klip</span>
              </>
            ) : (
              <>
                <Copy className="h-4 w-4 text-slate-600 shrink-0" aria-hidden="true" />
                <span>Salin pesan peringatan</span>
              </>
            )}
          </button>
        </div>

        {/* Disclaimer */}
        <div className="pt-5">
          <p className="text-xs leading-relaxed text-slate-500">{result.catatan_keamanan}</p>
        </div>
      </div>
    </section>
  );
}
