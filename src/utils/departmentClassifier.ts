export const KNOWN_DEPARTMENTS = [
  'Finance & Payroll',
  'IT & Helpdesk',
  'Executive Office',
  'Academic Faculty',
  'Admissions & Student Aid',
  'Human Resources',
  'Operations & Logistics',
  'General Campus',
] as const;

export function inferTargetDepartment(text: string, explicitDepartment?: string): string {
  if (explicitDepartment && KNOWN_DEPARTMENTS.includes(explicitDepartment as (typeof KNOWN_DEPARTMENTS)[number])) {
    return explicitDepartment;
  }
  const lower = text.toLowerCase();
  if (/(wire|invoice|billing|payroll|salary|bank|gift card|payment|tax|refund|treasury|fee|paypal|docusign)/.test(lower)) {
    return 'Finance & Payroll';
  }
  if (/(ceo|director|board|executive|confidential|president|dean|chancellor)/.test(lower)) {
    return 'Executive Office';
  }
  if (/(password|mfa|vpn|login|sso|oauth|helpdesk|portal|verify|credential|token|account|support|admin|microsoftonline|ssl)/.test(lower)) {
    return 'IT & Helpdesk';
  }
  if (/(cs402|prof\.|professor|lecture|syllabus|lab|exam|research|university\.edu|faculty|owasp)/.test(lower)) {
    return 'Academic Faculty';
  }
  if (/(student|scholarship|tuition|grant|admissions|campus|financial aid|enrollment)/.test(lower)) {
    return 'Admissions & Student Aid';
  }
  if (/(hr|benefits|onboarding|resume|employee|leave|policy|staff)/.test(lower)) {
    return 'Human Resources';
  }
  if (/(parcel|usps|delivery|shipping|courier|vendor|warehouse|procurement)/.test(lower)) {
    return 'Operations & Logistics';
  }
  return 'General Campus';
}
