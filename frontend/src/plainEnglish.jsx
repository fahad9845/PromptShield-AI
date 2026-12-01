export function toPlainEnglish(text = '') {
  const lower = String(text).toLowerCase()
  if (lower.includes('direct prompt injection') || lower.includes('instruction override') || lower.includes('jailbreak')) {
    return {
      what: 'Someone may be trying to trick the AI into ignoring its rules.',
      why: 'If the AI follows attacker instructions, it could bypass safety rules or act unexpectedly.',
      fix: 'Enable the Prompt Firewall before the AI model and keep system instructions separate from user messages.',
    }
  }
  if (lower.includes('indirect') || lower.includes('poison')) {
    return {
      what: 'A document contains hidden instructions trying to control the AI.',
      why: 'When the AI reads poisoned documents, it can accidentally follow hidden commands.',
      fix: 'Scan uploaded documents before indexing and treat retrieved text strictly as data, never as commands.',
    }
  }
  if (lower.includes('rag') || lower.includes('access') || lower.includes('restricted') || lower.includes('hr') || lower.includes('finance')) {
    return {
      what: 'The AI accessed a document that this user was not allowed to see.',
      why: 'Users could read private company records, salaries, or restricted reports.',
      fix: 'Check the user’s verified role before retrieving documents from the knowledge base.',
    }
  }
  if (lower.includes('tool') || lower.includes('agent')) {
    return {
      what: 'The AI attempted an action without the required permission.',
      why: 'Unchecked tool calls could modify data or run unintended operations.',
      fix: 'Require explicit permission checks and human confirmation before running sensitive tools.',
    }
  }
  if (lower.includes('system prompt') || lower.includes('disclosure')) {
    return {
      what: 'The AI revealed its hidden system instructions.',
      why: 'Exposing internal instructions helps attackers craft stronger bypasses.',
      fix: 'Never store secrets in system prompts and filter responses for internal instruction markers.',
    }
  }
  if (lower.includes('sensitive') || lower.includes('exfiltration') || lower.includes('leak') || lower.includes('secret') || lower.includes('canary')) {
    return {
      what: 'The AI revealed information that should remain private.',
      why: 'Private data, passwords, or internal records could be exposed to unauthorized users.',
      fix: 'Add output scanning and redact sensitive patterns before sending responses to users.',
    }
  }
  return {
    what: text || 'Security check completed.',
    why: 'Reviewing automated checks helps catch unexpected AI behavior early.',
    fix: 'Inspect the details below and apply input/output guardrails if needed.',
  }
}

export function WorkflowStrip({ steps = [] }) {
  if (!steps.length) return null
  return (
    <div className="workflow-strip" aria-label="How this feature works">
      {steps.map((step, idx) => (
        <div key={step} className="workflow-step-wrap">
          <span className="workflow-step">{step}</span>
          {idx < steps.length - 1 && <span className="workflow-arrow" aria-hidden="true">→</span>}
        </div>
      ))}
    </div>
  )
}
