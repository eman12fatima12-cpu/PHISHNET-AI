export function parseEmailTextFields(
  rawText: string,
  explicitSubject?: string,
  explicitSender?: string,
  explicitReplyTo?: string
): {
  subject: string;
  sender: string;
  replyTo: string;
  body: string;
} {
  let subject = (explicitSubject || '').trim();
  let sender = (explicitSender || '').trim();
  let replyTo = (explicitReplyTo || '').trim();
  const body = rawText.trim();

  const lines = body.split(/\r?\n/);
  const remaining: string[] = [];
  let inHeaderBlock = true;

  for (const line of lines) {
    if (inHeaderBlock) {
      const subjMatch = line.match(/^Subject:\s*(.+)$/i);
      const fromMatch = line.match(/^From:\s*(.+)$/i);
      const replyMatch = line.match(/^Reply-To:\s*(.+)$/i);
      if (subjMatch && !subject) {
        subject = subjMatch[1].trim();
        continue;
      }
      if (fromMatch && !sender) {
        sender = fromMatch[1].trim();
        continue;
      }
      if (replyMatch && !replyTo) {
        replyTo = replyMatch[1].trim();
        continue;
      }
      if (line.trim() === '') {
        inHeaderBlock = false;
        continue;
      }
      if (/^(To|Date|Return-Path|MIME-Version|Content-Type):/i.test(line)) {
        continue;
      }
    }
    inHeaderBlock = false;
    remaining.push(line);
  }

  return {
    subject: subject || 'Untitled Email Analysis',
    sender: sender || 'unknown-sender@unspecified',
    replyTo,
    body: remaining.join('\n').trim() || body,
  };
}
