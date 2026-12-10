import { useState } from 'react';
import { MessageSquareWarning } from 'lucide-react';
import type { MessageAnalysisResult, UserProfile } from '../../types/phishnet';
import { apiRequest } from '../../utils/api';
import { ExplainableResultPanel } from '../ExplainableResultPanel';

interface MessageScannerViewProps {
  token: string;
  user: UserProfile | null;
}

const CHANNELS = ['SMS', 'WhatsApp', 'Social Media DM', 'Messaging App'];

export function MessageScannerView({ token, user }: MessageScannerViewProps) {
  const [channel, setChannel] = useState('SMS');
  const [message, setMessage] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<MessageAnalysisResult | null>(null);

  async function handleAnalyze(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await apiRequest<MessageAnalysisResult>('/api/analyze/message', {
        method: 'POST',
        token,
        body: { channel, message },
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Message analysis failed.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="glass-surface rounded-xl p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-amber-500/15 border border-amber-500/30">
              <MessageSquareWarning className="h-5 w-5 text-amber-600 dark:text-amber-400" aria-hidden="true" />
            </div>
            <div>
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                Fraudulent Message &amp; Smishing Scanner
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Detects SMS smishing, gift-card impersonation, fake offers, and OTP solicitation across chat channels.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => {
                setChannel('SMS');
                setMessage(
                  'USPS Alert: Your parcel cannot be delivered due to invalid street number. Update address and pay $1.99 redelivery fee: http://usps-track-fee.xyz'
                );
              }}
              className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs text-slate-700 dark:text-slate-300 hover:border-rose-500/50 hover:text-slate-900 dark:hover:text-white cursor-pointer"
            >
              Parcel Fee Smishing
            </button>
            <button
              type="button"
              onClick={() => {
                setChannel('WhatsApp');
                setMessage(
                  'Hi this is your manager David, I am stuck in a meeting and need you to buy $500 in Apple gift cards ASAP and text me the codes.'
                );
              }}
              className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs text-slate-700 dark:text-slate-300 hover:border-amber-500/50 hover:text-slate-900 dark:hover:text-white cursor-pointer"
            >
              Gift Card Impersonation
            </button>
            <button
              type="button"
              onClick={() => {
                setChannel('Messaging App');
                setMessage('Hey! Are we still meeting at the library at 3 PM to review our cryptography presentation?');
              }}
              className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs text-slate-700 dark:text-slate-300 hover:border-emerald-500/50 hover:text-slate-900 dark:hover:text-white cursor-pointer"
            >
              Safe Chat Sample
            </button>
          </div>
        </div>

        <form onSubmit={handleAnalyze} className="space-y-4">
          <div className="space-y-1.5">
            <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">Message Channel</span>
            <div className="inline-flex flex-wrap gap-1 rounded-lg bg-slate-100 dark:bg-[#070B14] p-1 border border-slate-200 dark:border-slate-800">
              {CHANNELS.map((ch) => (
                <button
                  key={ch}
                  type="button"
                  onClick={() => setChannel(ch)}
                  className={`rounded-md px-3.5 py-1.5 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                    channel === ch
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                  }`}
                >
                  {ch}
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="message-text" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Message Text
            </label>
            <textarea
              id="message-text"
              rows={5}
              required
              value={message}
              onChange={(e) => setMessage(e.target.value)}
              placeholder="Paste suspicious SMS, WhatsApp, or social media DM text..."
              className="w-full rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] px-3.5 py-3 text-sm text-slate-900 dark:text-white placeholder:text-slate-400 dark:placeholder:text-slate-600 focus:border-blue-500 focus:outline-none"
            />
          </div>

          {error && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-50 dark:bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-700 dark:text-rose-300">
              {error}
            </div>
          )}

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={loading}
              className="rounded-lg bg-blue-600 px-5 py-2.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-60 transition-colors cursor-pointer"
            >
              {loading ? 'Classifying Message...' : 'Scan Message'}
            </button>
          </div>
        </form>
      </div>

      {result && (
        <div className="space-y-5">
          <div className="glass-surface rounded-xl p-5 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
            <div>
              <div className="font-semibold text-slate-700 dark:text-slate-300">Impersonation Cues</div>
              <div className="mt-1 text-slate-500 dark:text-slate-400">
                {result.impersonationFlags.length > 0 ? result.impersonationFlags.join(', ') : 'None detected'}
              </div>
            </div>
            <div>
              <div className="font-semibold text-slate-700 dark:text-slate-300">Payment / OTP Requests</div>
              <div className="mt-1 text-rose-600 dark:text-rose-300">
                {result.paymentFlags.length > 0 ? result.paymentFlags.join(', ') : 'None detected'}
              </div>
            </div>
            <div>
              <div className="font-semibold text-slate-700 dark:text-slate-300">Urgency Manipulation</div>
              <div className="mt-1 text-amber-600 dark:text-amber-300">
                {result.urgencyFlags.length > 0 ? result.urgencyFlags.join(', ') : 'None detected'}
              </div>
            </div>
            <div>
              <div className="font-semibold text-slate-700 dark:text-slate-300">Suspicious Offers</div>
              <div className="mt-1 text-slate-500 dark:text-slate-400">
                {result.offerFlags.length > 0 ? result.offerFlags.join(', ') : 'None detected'}
              </div>
            </div>
          </div>

          <ExplainableResultPanel
            moduleLabel={`Fraudulent Message Detector (${result.channel})`}
            target={result.messagePreview}
            explanation={result.explanation}
            timestamp={result.createdAt}
            analyst={user}
          />
        </div>
      )}
    </div>
  );
}
