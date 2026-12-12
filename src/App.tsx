import { useEffect, useRef, useState, type ChangeEvent, type DragEvent, type FormEvent } from 'react';
import {
  AlertCircle,
  Eraser,
  ImagePlus,
  Loader2,
  Lock,
  SearchCheck,
  Shield,
  Trash2,
} from 'lucide-react';
import { AgentLogPanel } from './components/AgentLogPanel';
import { VerdictCard } from './components/VerdictCard';
import { EXAMPLE_MESSAGES } from './data/exampleMessages';
import type { ApiErrorResponse, CekPesanResponse } from './types/cekdulu';

const MAX_CHARS = 2000;
const MAX_IMAGE_BYTES = 5 * 1024 * 1024;
const ALLOWED_IMAGE_TYPES = new Set(['image/jpeg', 'image/png', 'image/webp']);

interface SelectedImageState {
  file: File;
  previewUrl: string;
  mimeType: string;
  base64Data: string;
}

function formatFileSize(bytes: number): string {
  if (bytes < 1024 * 1024) {
    return `${Math.max(1, Math.round(bytes / 1024))} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2).replace('.', ',')} MB`;
}

function readFileAsBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result !== 'string') {
        reject(new Error('Gagal membaca file gambar.'));
        return;
      }
      const commaIndex = reader.result.indexOf(',');
      resolve(commaIndex >= 0 ? reader.result.slice(commaIndex + 1) : reader.result);
    };
    reader.onerror = () => reject(new Error('Gagal membaca file gambar.'));
    reader.readAsDataURL(file);
  });
}

export default function App() {
  const [message, setMessage] = useState('');
  const [selectedImage, setSelectedImage] = useState<SelectedImageState | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [result, setResult] = useState<CekPesanResponse | null>(null);

  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const resultAnchorRef = useRef<HTMLDivElement>(null);

  const charCount = message.length;
  const isOverLimit = charCount > MAX_CHARS;

  useEffect(() => {
    return () => {
      if (selectedImage?.previewUrl) {
        URL.revokeObjectURL(selectedImage.previewUrl);
      }
    };
  }, [selectedImage]);

  async function processSelectedFile(file: File) {
    setErrorMsg(null);

    const normalizedType = file.type.toLowerCase();
    const hasAllowedExt = /\.(jpe?g|png|webp)$/i.test(file.name);
    const resolvedMime = ALLOWED_IMAGE_TYPES.has(normalizedType)
      ? normalizedType
      : hasAllowedExt
        ? file.name.toLowerCase().endsWith('.png')
          ? 'image/png'
          : file.name.toLowerCase().endsWith('.webp')
            ? 'image/webp'
            : 'image/jpeg'
        : '';

    if (!resolvedMime || !ALLOWED_IMAGE_TYPES.has(resolvedMime)) {
      setErrorMsg('Format gambar tidak didukung. Pilih gambar berformat JPG, PNG, atau WEBP.');
      if (fileInputRef.current) fileInputRef.current.value = '';
      return;
    }

    if (file.size === 0) {
      setErrorMsg('File gambar kosong atau rusak. Silakan pilih gambar lain.');
      if (fileInputRef.current) fileInputRef.current.value = '';
      return;
    }

    if (file.size > MAX_IMAGE_BYTES) {
      setErrorMsg(
        `Ukuran gambar (${formatFileSize(file.size)}) melebihi batas maksimal 5 MB. Pilih gambar yang lebih kecil lalu coba lagi.`
      );
      if (fileInputRef.current) fileInputRef.current.value = '';
      return;
    }

    try {
      const base64Data = await readFileAsBase64(file);
      const previewUrl = URL.createObjectURL(file);

      setSelectedImage((prev) => {
        if (prev?.previewUrl) {
          URL.revokeObjectURL(prev.previewUrl);
        }
        return {
          file,
          previewUrl,
          mimeType: resolvedMime,
          base64Data,
        };
      });
    } catch {
      setErrorMsg('Gambar tidak dapat dibaca oleh browser. Silakan pilih file gambar lain.');
    }
  }

  function handleFileChange(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (file) {
      void processSelectedFile(file);
    }
  }

  function handleDrop(e: DragEvent<HTMLDivElement>) {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) {
      void processSelectedFile(file);
    }
  }

  function handleRemoveImage() {
    setSelectedImage((prev) => {
      if (prev?.previewUrl) {
        URL.revokeObjectURL(prev.previewUrl);
      }
      return null;
    });
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
    setErrorMsg(null);
  }

  async function handleCheck(e: FormEvent) {
    e.preventDefault();
    setErrorMsg(null);

    const hasText = message.trim().length > 0;
    const hasImage = selectedImage !== null;

    if (!hasText && !hasImage) {
      setErrorMsg(
        'Silakan tempel isi pesan atau unggah screenshot chat yang ingin diperiksa terlebih dahulu.'
      );
      textareaRef.current?.focus();
      return;
    }

    if (isOverLimit) {
      setErrorMsg(
        `Panjang pesan ${charCount.toLocaleString('id-ID')} karakter, melebihi batas maksimal ${MAX_CHARS.toLocaleString('id-ID')} karakter. Mohon persingkat pesan lalu coba lagi.`
      );
      textareaRef.current?.focus();
      return;
    }

    setIsLoading(true);

    try {
      const payload: {
        message?: string;
        image?: { mimeType: string; data: string };
      } = {};

      if (hasText) {
        payload.message = message;
      }
      if (selectedImage) {
        payload.image = {
          mimeType: selectedImage.mimeType,
          data: selectedImage.base64Data,
        };
      }

      const response = await fetch('/api/cek-pesan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });

      const data = (await response.json()) as CekPesanResponse | ApiErrorResponse;

      if (!response.ok) {
        const errData = data as ApiErrorResponse;
        setErrorMsg(
          errData.error || 'Maaf, pesan belum dapat diperiksa saat ini. Coba lagi sebentar.'
        );
        return;
      }

      setResult(data as CekPesanResponse);

      window.setTimeout(() => {
        if (window.innerWidth < 1024 && resultAnchorRef.current) {
          resultAnchorRef.current.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
      }, 60);
    } catch {
      setErrorMsg('Koneksi terganggu. Periksa jaringan internet Anda lalu coba kembali.');
    } finally {
      setIsLoading(false);
    }
  }

  function handleClearText() {
    setMessage('');
    setErrorMsg(null);
    if (!selectedImage) {
      setResult(null);
    }
    textareaRef.current?.focus();
  }

  function handleSelectExample(text: string) {
    setMessage(text);
    setErrorMsg(null);
  }

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 text-slate-900">
      {/* Compact Top Bar */}
      <header className="sticky top-0 z-30 h-14 border-b border-slate-200 bg-white/90 backdrop-blur-md">
        <div className="mx-auto flex h-full max-w-6xl items-center justify-between gap-4 px-4 sm:px-6">
          <a
            href="/"
            className="flex items-center gap-2.5 text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0"
          >
            <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-teal-800 text-white">
              <Shield className="h-4 w-4" aria-hidden="true" />
            </span>
            <span>CekDulu</span>
          </a>

          <div className="flex items-center gap-1.5 text-xs text-slate-500 whitespace-nowrap shrink-0">
            <Lock className="h-3.5 w-3.5 text-teal-800" aria-hidden="true" />
            <span className="sm:hidden">Tidak disimpan</span>
            <span className="hidden sm:inline">Pesan &amp; gambar tidak disimpan</span>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 sm:px-6 sm:py-10">
        <div className="max-w-2xl">
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 sm:text-3xl text-balance">
            Periksa pesan mencurigakan sebelum klik atau transfer.
          </h1>
          <p className="mt-2 text-base leading-relaxed text-slate-600">
            Tempel isi SMS, WhatsApp, email, atau unggah screenshot chat. Tautan diperiksa sebagai
            teks tanpa pernah dibuka.
          </p>
        </div>

        <div className="mt-6 sm:mt-8 grid grid-cols-1 gap-6 lg:grid-cols-12 lg:items-start lg:gap-8">
          {/* Left Column: Input Form */}
          <div className="lg:col-span-5">
            <form
              onSubmit={handleCheck}
              className="rounded-2xl border border-slate-200 bg-white p-4 sm:p-6 shadow-sm"
            >
              <div className="flex items-center justify-between gap-2">
                <label htmlFor="pesan-input" className="text-sm font-semibold text-slate-900">
                  Isi Pesan yang Ingin Diperiksa
                </label>
                {message.length > 0 && (
                  <button
                    type="button"
                    onClick={handleClearText}
                    className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-100 hover:text-slate-900 cursor-pointer whitespace-nowrap"
                  >
                    <Eraser className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Hapus teks</span>
                  </button>
                )}
              </div>

              <textarea
                ref={textareaRef}
                id="pesan-input"
                name="pesan"
                rows={5}
                value={message}
                onChange={(e) => {
                  setMessage(e.target.value);
                  if (errorMsg) setErrorMsg(null);
                }}
                placeholder="Tempel teks SMS, pesan WhatsApp, atau isi email di sini (opsional jika unggah screenshot)..."
                aria-describedby="char-counter"
                className={`mt-2.5 w-full resize-y rounded-xl border bg-slate-50 px-4 py-3 text-base leading-relaxed text-slate-900 placeholder:text-slate-400 transition-colors focus:bg-white focus:outline-2 focus:outline-offset-0 ${
                  isOverLimit
                    ? 'border-red-400 focus:outline-red-600'
                    : 'border-slate-300 focus:border-teal-800 focus:outline-teal-800'
                }`}
              />

              <div className="mt-2 flex items-center justify-between gap-2 text-xs">
                <span className="text-slate-500">Maksimal 2.000 karakter</span>
                <span
                  id="char-counter"
                  className={`font-mono tabular-nums ${
                    isOverLimit ? 'font-semibold text-red-700' : 'text-slate-500'
                  }`}
                >
                  {charCount.toLocaleString('id-ID')} / {MAX_CHARS.toLocaleString('id-ID')}
                </span>
              </div>

              {/* Example Quick-Fill Buttons */}
              <div className="mt-4 pt-4 border-t border-slate-100">
                <p className="text-xs font-medium text-slate-500">Coba contoh pesan:</p>
                <div className="mt-2 flex flex-wrap gap-2">
                  {EXAMPLE_MESSAGES.map((example) => (
                    <button
                      key={example.id}
                      type="button"
                      onClick={() => handleSelectExample(example.text)}
                      className="min-h-[40px] rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs font-medium text-slate-700 transition-colors hover:border-slate-300 hover:bg-slate-100 active:scale-[0.98] cursor-pointer whitespace-nowrap"
                    >
                      {example.label}
                    </button>
                  ))}
                </div>
              </div>

              {/* Screenshot Upload & Preview */}
              <div className="mt-4 pt-4 border-t border-slate-100">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-slate-900">
                    Atau Unggah Screenshot Chat
                  </span>
                  <span className="text-xs text-slate-500 tabular-nums">Maks. 5 MB</span>
                </div>

                <input
                  ref={fileInputRef}
                  id="screenshot-input"
                  type="file"
                  accept="image/jpeg,image/png,image/webp,.jpg,.jpeg,.png,.webp"
                  onChange={handleFileChange}
                  className="sr-only"
                />

                {!selectedImage ? (
                  <div
                    onDragOver={(e) => {
                      e.preventDefault();
                      setIsDragging(true);
                    }}
                    onDragLeave={() => setIsDragging(false)}
                    onDrop={handleDrop}
                    className={`mt-2.5 rounded-xl border border-dashed p-3 transition-colors ${
                      isDragging
                        ? 'border-teal-700 bg-teal-50/60'
                        : 'border-slate-300 bg-slate-50/70'
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => fileInputRef.current?.click()}
                      className="flex min-h-[52px] w-full items-center justify-center gap-2.5 rounded-xl border border-slate-300 bg-white px-4 py-3 text-sm font-semibold text-slate-900 shadow-xs transition-colors hover:bg-slate-50 active:scale-[0.99] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-800 cursor-pointer"
                    >
                      <ImagePlus className="h-5 w-5 text-teal-800 shrink-0" aria-hidden="true" />
                      <span>Unggah Screenshot Chat</span>
                    </button>
                    <p className="mt-2 text-center text-xs text-slate-500">
                      Format JPG, PNG, atau WEBP · Gambar tidak disimpan di server
                    </p>
                  </div>
                ) : (
                  <div className="mt-2.5 rounded-xl border border-slate-200 bg-slate-50 p-3 space-y-3">
                    <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
                      <img
                        src={selectedImage.previewUrl}
                        alt="Pratinjau screenshot chat yang akan diperiksa"
                        className="max-h-64 w-full object-contain bg-slate-100"
                      />
                    </div>
                    <div className="flex items-center justify-between gap-3 text-xs text-slate-600">
                      <span className="truncate font-medium text-slate-800">
                        {selectedImage.file.name}
                      </span>
                      <span className="shrink-0 font-mono tabular-nums text-slate-500">
                        {formatFileSize(selectedImage.file.size)}
                      </span>
                    </div>
                    <div className="grid grid-cols-2 gap-2">
                      <button
                        type="button"
                        onClick={() => fileInputRef.current?.click()}
                        className="flex min-h-[44px] items-center justify-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-800 transition-colors hover:bg-slate-100 cursor-pointer whitespace-nowrap"
                      >
                        <ImagePlus className="h-4 w-4 shrink-0" aria-hidden="true" />
                        <span>Ganti gambar</span>
                      </button>
                      <button
                        type="button"
                        onClick={handleRemoveImage}
                        className="flex min-h-[44px] items-center justify-center gap-1.5 rounded-xl border border-red-200 bg-white px-3 py-2 text-xs font-semibold text-red-700 transition-colors hover:bg-red-50 cursor-pointer whitespace-nowrap"
                      >
                        <Trash2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                        <span>Hapus gambar</span>
                      </button>
                    </div>
                  </div>
                )}
              </div>

              {/* Friendly Error Message */}
              {errorMsg && (
                <div
                  role="alert"
                  className="mt-4 flex items-start gap-2.5 rounded-xl border border-red-200 bg-red-50 p-3.5 text-sm text-red-900"
                >
                  <AlertCircle className="h-4 w-4 text-red-700 shrink-0 mt-0.5" aria-hidden="true" />
                  <p className="leading-relaxed">{errorMsg}</p>
                </div>
              )}

              {/* Primary CTA */}
              <button
                type="submit"
                disabled={isLoading}
                className="mt-5 flex min-h-[52px] w-full items-center justify-center gap-2.5 rounded-xl bg-teal-800 px-6 py-3.5 text-base font-semibold text-white shadow-sm transition-colors hover:bg-teal-900 active:scale-[0.99] disabled:cursor-not-allowed disabled:opacity-70 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-900 cursor-pointer whitespace-nowrap"
              >
                {isLoading ? (
                  <>
                    <Loader2 className="h-5 w-5 animate-spin shrink-0" aria-hidden="true" />
                    <span>
                      {selectedImage
                        ? 'Membaca gambar & memeriksa pesan...'
                        : 'Sedang memeriksa pesan...'}
                    </span>
                  </>
                ) : (
                  <>
                    <SearchCheck className="h-5 w-5 shrink-0" aria-hidden="true" />
                    <span>Periksa Pesan</span>
                  </>
                )}
              </button>
            </form>
          </div>

          {/* Right Column: Result Card & Collapsible Agent Log */}
          <div ref={resultAnchorRef} className="lg:col-span-7 space-y-5 scroll-mt-20">
            {isLoading && (
              <div
                aria-live="polite"
                className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm space-y-4"
              >
                <div className="flex items-center gap-3">
                  <Loader2 className="h-5 w-5 animate-spin text-teal-800" aria-hidden="true" />
                  <p className="text-sm font-semibold text-slate-900">
                    {selectedImage
                      ? 'Membaca teks dari screenshot, lalu mengekstrak indikator & menganalisis tautan...'
                      : 'Agent sedang mengekstrak indikator dan menganalisis tautan...'}
                  </p>
                </div>
                <p className="text-sm text-slate-600 leading-relaxed">
                  Pemeriksaan dilakukan tanpa membuka tautan apa pun dan tanpa menyimpan pesan atau
                  gambar Anda.
                </p>
              </div>
            )}

            {!isLoading && result && (
              <>
                <VerdictCard result={result} />
                <AgentLogPanel logs={result.log_agent} />
              </>
            )}

            {!isLoading && !result && (
              <div className="rounded-2xl border border-slate-200 bg-white p-6 sm:p-7 shadow-sm space-y-5">
                <h2 className="text-base font-semibold text-slate-900">
                  Yang diperiksa oleh CekDulu
                </h2>
                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div className="space-y-1">
                    <p className="text-sm font-semibold text-slate-900">1. Baca teks & indikator</p>
                    <p className="text-sm leading-relaxed text-slate-600">
                      Membaca teks pesan maupun screenshot chat untuk mendeteksi tautan, nomor
                      telepon, rekening, instansi yang dicatut, serta modus penipuan.
                    </p>
                  </div>
                  <div className="space-y-1">
                    <p className="text-sm font-semibold text-slate-900">2. Analisis domain pasif</p>
                    <p className="text-sm leading-relaxed text-slate-600">
                      Memeriksa susunan teks URL untuk mendeteksi pemendek link, file .apk, domain
                      tiruan (typo-squatting), dan akhiran domain mencurigakan tanpa membukanya.
                    </p>
                  </div>
                  <div className="space-y-1">
                    <p className="text-sm font-semibold text-slate-900">3. Penjagaan privasi</p>
                    <p className="text-sm leading-relaxed text-slate-600">
                      Nomor telepon dan rekening disamarkan pada log pemeriksaan. Teks dan gambar
                      tidak pernah disimpan ke server.
                    </p>
                  </div>
                  <div className="space-y-1">
                    <p className="text-sm font-semibold text-slate-900">
                      4. Peringatan siap bagikan
                    </p>
                    <p className="text-sm leading-relaxed text-slate-600">
                      Menyediakan ringkasan alasan dalam bahasa sederhana dan pesan pengingat siap
                      salin untuk grup keluarga.
                    </p>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      </main>

      {/* Quiet Footer */}
      <footer className="border-t border-slate-200 bg-white">
        <div className="mx-auto flex max-w-6xl flex-col gap-2 px-4 py-5 text-xs text-slate-500 sm:flex-row sm:items-center sm:justify-between sm:px-6">
          <span>CekDulu · Alat bantu pemeriksaan pesan mencurigakan</span>
          <span>Isi pesan dan gambar diproses sementara dan tidak disimpan di server.</span>
        </div>
      </footer>
    </div>
  );
}
