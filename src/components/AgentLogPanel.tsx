import { useState } from 'react';
import { ChevronDown, ChevronUp, Wrench } from 'lucide-react';
import type { AgentLogEntry } from '../types/cekdulu';

interface AgentLogPanelProps {
  logs: AgentLogEntry[];
}

export function AgentLogPanel({ logs }: AgentLogPanelProps) {
  const [isOpen, setIsOpen] = useState(false);

  return (
    <section
      aria-label="Log Agent"
      className="rounded-2xl border border-slate-200 bg-white shadow-sm overflow-hidden"
    >
      <button
        type="button"
        onClick={() => setIsOpen((prev) => !prev)}
        aria-expanded={isOpen}
        aria-controls="agent-log-content"
        className="flex min-h-[52px] w-full items-center justify-between gap-3 px-5 py-3.5 text-left transition-colors hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-teal-800 cursor-pointer"
      >
        <div className="flex items-center gap-3 min-w-0">
          <Wrench className="h-4 w-4 text-slate-500 shrink-0" aria-hidden="true" />
          <div className="min-w-0">
            <span className="text-sm font-semibold text-slate-900">Log Agent</span>
            <span className="ml-2 text-xs text-slate-500 tabular-nums">
              {logs.length} pemanggilan tool
            </span>
          </div>
        </div>
        <span className="flex items-center gap-1.5 text-xs font-medium text-slate-600 shrink-0 whitespace-nowrap">
          <span>{isOpen ? 'Tutup' : 'Lihat detail'}</span>
          {isOpen ? (
            <ChevronUp className="h-4 w-4" aria-hidden="true" />
          ) : (
            <ChevronDown className="h-4 w-4" aria-hidden="true" />
          )}
        </span>
      </button>

      {isOpen && (
        <div id="agent-log-content" className="border-t border-slate-200 bg-slate-50 p-4 sm:p-5 space-y-4">
          <p className="text-xs leading-relaxed text-slate-600">
            Catatan setiap tool yang dijalankan oleh agent selama pemeriksaan. Nomor telepon dan
            rekening disamarkan untuk melindungi privasi.
          </p>

          {logs.length === 0 ? (
            <p className="text-xs text-slate-500">Tidak ada pemanggilan tool yang tercatat.</p>
          ) : (
            <ol className="space-y-3">
              {logs.map((entry, idx) => (
                <li
                  key={entry.id}
                  className="rounded-xl border border-slate-200 bg-white p-3.5 text-xs"
                >
                  <div className="flex items-center justify-between gap-2 pb-2.5 border-b border-slate-100">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="font-mono font-semibold text-slate-900 tabular-nums">
                        {idx + 1}. {entry.tool}
                      </span>
                    </div>
                    <span className="font-mono text-slate-500 tabular-nums shrink-0">
                      {entry.durasi_ms} ms
                    </span>
                  </div>

                  <div className="mt-2.5 space-y-2.5">
                    <div>
                      <p className="text-[11px] font-semibold text-slate-500">Input</p>
                      <pre className="mt-1 overflow-x-auto rounded-lg bg-slate-50 p-2.5 font-mono text-[11px] leading-relaxed text-slate-800">
                        {JSON.stringify(entry.input, null, 2)}
                      </pre>
                    </div>
                    <div>
                      <p className="text-[11px] font-semibold text-slate-500">Hasil</p>
                      <pre className="mt-1 overflow-x-auto rounded-lg bg-slate-50 p-2.5 font-mono text-[11px] leading-relaxed text-slate-800">
                        {JSON.stringify(entry.output, null, 2)}
                      </pre>
                    </div>
                  </div>
                </li>
              ))}
            </ol>
          )}
        </div>
      )}
    </section>
  );
}
