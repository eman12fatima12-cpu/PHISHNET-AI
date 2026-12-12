import { useEffect, useState } from 'react';
import { Award, BookOpen, CheckCircle2, Crosshair, GraduationCap, HelpCircle } from 'lucide-react';
import type { AwarenessProgressItem } from '../../types/phishnet';
import { apiRequest } from '../../utils/api';

interface SecurityAwarenessViewProps {
  token: string;
  onNavigate?: (tab: string) => void;
}

const LESSONS = [
  {
    id: 'lesson-urgency',
    title: '01. Recognizing Artificial Urgency & Authority Framing',
    topic: 'Social Engineering',
    summary:
      'Attackers fabricate deadlines ("within 24 hours", "final notice") or impersonate executives and IT staff to bypass rational verification.',
    tips: [
      'Pause whenever an unexpected message demands immediate credential entry or money transfer.',
      'Verify executive or HR payment requests via a separate, known phone number or internal chat.',
    ],
  },
  {
    id: 'lesson-domains',
    title: '02. Inspecting Lookalike Domains & Punycode Homoglyphs',
    topic: 'URL Hygiene',
    summary:
      'Phishing domains often substitute characters (paypa1 vs paypal), bury the true root domain behind deep subdomains, or use free high-abuse TLDs.',
    tips: [
      'Read domains from right to left before the first single slash to identify the true registered organization.',
      'Be wary of raw IPv4 addresses or "xn--" Punycode labels in authentication links.',
    ],
  },
  {
    id: 'lesson-smishing',
    title: '03. Defending Against SMS Smishing & Parcel Fee Scams',
    topic: 'Mobile Threats',
    summary:
      'Fraudulent texts impersonate postal carriers, toll agencies, or banks asking for tiny redelivery fees to harvest full payment card details.',
    tips: [
      'Never click tracking links inside unsolicited SMS messages; check tracking directly on the carrier official site.',
      'Legitimate support teams never ask you to forward a 6-digit OTP verification code.',
    ],
  },
  {
    id: 'lesson-tls',
    title: '04. Understanding HTTPS Padlocks vs Domain Legitimacy',
    topic: 'Web Security',
    summary:
      'A valid TLS certificate encrypts traffic in transit, but attackers can also obtain free TLS certificates for lookalike phishing domains.',
    tips: [
      'HTTPS proves encryption, not organizational trustworthiness—always confirm the exact root domain name.',
      'Use a password manager that refuses to auto-fill credentials on lookalike domains.',
    ],
  },
];

const SIMULATED_SCENARIOS = [
  {
    id: 'sim-1',
    title: 'Simulated Campus IT Password Notice (Harmless Training Example)',
    content:
      'From: helpdesk@university-portal-auth.top | Subject: Password Expires in 2 Hours | Body: Click http://192.168.44.12/cas-renew and enter your student password to avoid mailbox deletion.',
    redFlags: [
      'External lookalike domain (.top) instead of official .edu address',
      'Raw IPv4 host in the authentication link',
      '2-hour artificial countdown threat',
    ],
  },
  {
    id: 'sim-2',
    title: 'Simulated Executive Gift Card Request (Harmless Training Example)',
    content:
      'From: director.office@gmail-exec-private.com | Body: I am in a confidential board meeting and need you to purchase five $100 gift cards ASAP and reply with the codes.',
    redFlags: [
      'Free consumer-style lookalike sender domain',
      'Request for untraceable gift card codes under secrecy',
      'Urgent ASAP pressure to prevent phone verification',
    ],
  },
];

const QUIZ_QUESTIONS = [
  {
    id: 'q1',
    question: 'Which part of https://login.microsoft.com.verify-portal.tk/auth is the actual registered root domain?',
    options: ['microsoft.com', 'login.microsoft', 'verify-portal.tk', 'auth'],
    correctIndex: 2,
    explanation: 'The registered root domain immediately precedes the first single "/" after the host—here, verify-portal.tk.',
  },
  {
    id: 'q2',
    question: 'Does seeing HTTPS and a valid TLS padlock guarantee a website is not a phishing site?',
    options: [
      'Yes, Certificate Authorities only issue certificates to legitimate brands',
      'No, attackers can obtain valid TLS certificates for lookalike domains',
      'Yes, if the URL also contains the brand name',
      'Only when opened in incognito mode',
    ],
    correctIndex: 1,
    explanation: 'TLS protects data in transit, not domain intent. Always verify the exact root domain spelling.',
  },
  {
    id: 'q3',
    question: 'Someone texts claiming they accidentally sent their 6-digit verification code to your phone and asks you to send it back. What is likely happening?',
    options: [
      'A harmless carrier routing delay',
      'An account takeover / MFA interception attempt against your account',
      'An automatic bank balance check',
      'A standard TLS handshake verification',
    ],
    correctIndex: 1,
    explanation: 'Attackers trigger password resets or MFA prompts on your account and trick you into handing over the 6-digit OTP.',
  },
  {
    id: 'q4',
    question: 'What is the safest immediate action when receiving an urgent wire transfer email from an executive?',
    options: [
      'Reply directly to the email thread asking if it is real',
      'Click the attached invoice to inspect bank routing numbers',
      'Verify independently using a previously known phone number or internal directory',
      'Process half the amount first to test',
    ],
    correctIndex: 2,
    explanation: 'Out-of-band verification via a known trusted contact stops Business Email Compromise (BEC) attacks.',
  },
];

export function SecurityAwarenessView({ token, onNavigate }: SecurityAwarenessViewProps) {
  const [progress, setProgress] = useState<AwarenessProgressItem[]>([]);
  const [revealedSims, setRevealedSims] = useState<Record<string, boolean>>({});
  const [answers, setAnswers] = useState<Record<string, number>>({});
  const [quizSubmitted, setQuizSubmitted] = useState(false);
  const [savingQuiz, setSavingQuiz] = useState(false);

  useEffect(() => {
    apiRequest<{ progress: AwarenessProgressItem[] }>('/api/awareness/progress', { token })
      .then((res) => setProgress(res.progress))
      .catch(() => setProgress([]));
  }, [token]);

  async function toggleLessonComplete(lessonId: string) {
    const existing = progress.find((p) => p.lessonId === lessonId);
    const nextCompleted = !existing?.completed;
    await apiRequest('/api/awareness/progress', {
      method: 'POST',
      token,
      body: {
        lessonId,
        completed: nextCompleted,
        quizScore: existing?.quizScore || 0,
        quizTotal: existing?.quizTotal || 0,
      },
    });
    const res = await apiRequest<{ progress: AwarenessProgressItem[] }>('/api/awareness/progress', { token });
    setProgress(res.progress);
  }

  async function submitQuiz() {
    let score = 0;
    QUIZ_QUESTIONS.forEach((q) => {
      if (answers[q.id] === q.correctIndex) score++;
    });
    setQuizSubmitted(true);
    setSavingQuiz(true);
    try {
      await apiRequest('/api/awareness/progress', {
        method: 'POST',
        token,
        body: {
          lessonId: 'master-quiz',
          completed: score >= 3,
          quizScore: score,
          quizTotal: QUIZ_QUESTIONS.length,
        },
      });
      const res = await apiRequest<{ progress: AwarenessProgressItem[] }>('/api/awareness/progress', { token });
      setProgress(res.progress);
    } finally {
      setSavingQuiz(false);
    }
  }

  const completedLessons = LESSONS.filter((l) => progress.find((p) => p.lessonId === l.id)?.completed).length;
  const bestQuiz = progress.find((p) => p.lessonId === 'master-quiz');

  return (
    <div className="space-y-6">
      {/* Header & Progress */}
      <div className="glass-surface rounded-xl p-6 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-emerald-500/15 border border-emerald-500/30">
            <GraduationCap className="h-5 w-5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
          </div>
          <div>
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
              Security Awareness Center
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Interactive phishing literacy modules, harmless simulated scenarios, and mastery tracking.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-6 font-mono tabular-nums text-xs">
          <div>
            <div className="text-slate-500 dark:text-slate-400 font-sans">Lessons Completed</div>
            <div className="text-lg font-semibold text-slate-900 dark:text-white">
              {completedLessons} / {LESSONS.length}
            </div>
          </div>
          <div>
            <div className="text-slate-500 dark:text-slate-400 font-sans">Best Quiz Score</div>
            <div className="text-lg font-semibold text-emerald-600 dark:text-emerald-400">
              {bestQuiz ? `${bestQuiz.quizScore} / ${bestQuiz.quizTotal}` : 'Not taken'}
            </div>
          </div>
        </div>
      </div>

      {onNavigate && (
        <div className="glass-elevated rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-cyan-500/15 border border-cyan-500/30 shrink-0">
              <Crosshair className="h-5 w-5 text-cyan-600 dark:text-cyan-400" aria-hidden="true" />
            </div>
            <div>
              <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                Interactive Spear-Phishing Simulation Lab
              </h3>
              <p className="text-xs text-slate-600 dark:text-slate-300">
                Practice spotting header mismatches, hidden URLs, BEC wire traps, and OTP scams in an inbox drill.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('simulation')}
            className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500 transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            Launch Simulation Drill
          </button>
        </div>
      )}

      {/* Lessons Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        {LESSONS.map((lesson) => {
          const isDone = Boolean(progress.find((p) => p.lessonId === lesson.id)?.completed);
          return (
            <div key={lesson.id} className="glass-surface rounded-xl p-6 flex flex-col justify-between gap-4">
              <div className="space-y-2.5">
                <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
                  <span className="inline-flex items-center gap-1.5 text-cyan-700 dark:text-cyan-400">
                    <BookOpen className="h-3.5 w-3.5" aria-hidden="true" />
                    {lesson.topic}
                  </span>
                  {isDone && (
                    <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-medium">
                      <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                      Completed
                    </span>
                  )}
                </div>
                <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">{lesson.title}</h3>
                <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">{lesson.summary}</p>
                <ul className="space-y-1.5 pt-1 text-xs text-slate-500 dark:text-slate-400">
                  {lesson.tips.map((tip, idx) => (
                    <li key={idx} className="flex items-start gap-2">
                      <span className="text-blue-600 dark:text-blue-400">-</span>
                      <span>{tip}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <button
                type="button"
                onClick={() => toggleLessonComplete(lesson.id)}
                className={`self-start rounded-lg px-3.5 py-2 text-xs font-medium transition-colors cursor-pointer ${
                  isDone
                    ? 'border border-emerald-500/40 bg-emerald-50 dark:bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                    : 'bg-blue-600 text-white hover:bg-blue-500'
                }`}
              >
                {isDone ? 'Mark Incomplete' : 'Mark Lesson Complete'}
              </button>
            </div>
          );
        })}
      </div>

      {/* Simulated Scenarios */}
      <div className="glass-surface rounded-xl p-6 space-y-4">
        <div>
          <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
            Harmless Simulated Phishing Scenarios
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Examine each synthetic example to identify social-engineering red flags before revealing the answer key.
          </p>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {SIMULATED_SCENARIOS.map((sim) => {
            const revealed = Boolean(revealedSims[sim.id]);
            return (
              <div key={sim.id} className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/70 p-4 space-y-3">
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">{sim.title}</div>
                <p className="font-mono text-xs text-slate-700 dark:text-slate-300 leading-relaxed">{sim.content}</p>
                {revealed ? (
                  <ul className="space-y-1 text-xs text-amber-700 dark:text-amber-300 border-t border-slate-200 dark:border-slate-800 pt-3">
                    {sim.redFlags.map((flag, i) => (
                      <li key={i}>• {flag}</li>
                    ))}
                  </ul>
                ) : (
                  <button
                    type="button"
                    onClick={() => setRevealedSims((prev) => ({ ...prev, [sim.id]: true }))}
                    className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-blue-600 dark:text-cyan-400 hover:border-blue-500/50 cursor-pointer"
                  >
                    Reveal Red Flags
                  </button>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Interactive Quiz */}
      <div className="glass-surface rounded-xl p-6 space-y-5">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <HelpCircle className="h-4 w-4 text-blue-600 dark:text-blue-400" aria-hidden="true" />
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Phishing Defense Mastery Quiz
            </h3>
          </div>
          {quizSubmitted && (
            <div className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-600 dark:text-emerald-400">
              <Award className="h-4 w-4" aria-hidden="true" />
              Score:{' '}
              {QUIZ_QUESTIONS.filter((q) => answers[q.id] === q.correctIndex).length} / {QUIZ_QUESTIONS.length}
            </div>
          )}
        </div>

        <div className="space-y-5">
          {QUIZ_QUESTIONS.map((q, qIdx) => (
            <div key={q.id} className="space-y-2.5 border-b border-slate-200 dark:border-slate-800/70 pb-4 last:border-b-0">
              <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                {qIdx + 1}. {q.question}
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {q.options.map((opt, optIdx) => {
                  const selected = answers[q.id] === optIdx;
                  const isCorrect = optIdx === q.correctIndex;
                  let style =
                    'border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/70 text-slate-700 dark:text-slate-300 hover:border-slate-300 dark:hover:border-slate-700';
                  if (quizSubmitted) {
                    if (isCorrect) style = 'border-emerald-500/60 bg-emerald-50 dark:bg-emerald-500/10 text-emerald-800 dark:text-emerald-300';
                    else if (selected) style = 'border-rose-500/60 bg-rose-50 dark:bg-rose-500/10 text-rose-800 dark:text-rose-300';
                  } else if (selected) {
                    style = 'border-blue-500 bg-blue-50 dark:bg-blue-600/15 text-blue-900 dark:text-white';
                  }

                  return (
                    <button
                      key={optIdx}
                      type="button"
                      disabled={quizSubmitted}
                      onClick={() => setAnswers((prev) => ({ ...prev, [q.id]: optIdx }))}
                      className={`text-left rounded-lg border px-3.5 py-2.5 text-xs transition-colors cursor-pointer ${style}`}
                    >
                      {opt}
                    </button>
                  );
                })}
              </div>
              {quizSubmitted && <p className="text-xs text-slate-500 dark:text-slate-400">{q.explanation}</p>}
            </div>
          ))}
        </div>

        <div className="flex items-center gap-3">
          {!quizSubmitted ? (
            <button
              type="button"
              disabled={savingQuiz || Object.keys(answers).length < QUIZ_QUESTIONS.length}
              onClick={submitQuiz}
              className="rounded-lg bg-blue-600 px-5 py-2.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50 cursor-pointer"
            >
              {savingQuiz ? 'Saving Score...' : 'Submit Quiz Answers'}
            </button>
          ) : (
            <button
              type="button"
              onClick={() => {
                setAnswers({});
                setQuizSubmitted(false);
              }}
              className="rounded-lg border border-slate-300 dark:border-slate-700 px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:text-slate-900 dark:hover:text-white cursor-pointer"
            >
              Retake Quiz
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
