export default function FindingMappings({ mapping }) {
  if (!mapping || mapping.state === 'unmapped') return <div className="finding-mappings">
    <strong>OWASP 2025: Unmapped</strong>
    <p>{mapping?.unmapped_reason ?? 'No supported mapping has been recorded for this finding.'}</p>
  </div>
  return <div className="finding-mappings">
    <strong>OWASP Top 10 for LLM Applications · {mapping.edition}</strong>
    <ul>{mapping.categories.map(category => <li key={category.id}>
      <a href={category.source_url} target="_blank" rel="noreferrer">{category.id} — {category.name}</a>
      <p>{category.rationale}</p>
      <small>Evidence: {category.evidence_id} · Matches: {category.matched_evidence_indexes?.map(index => index + 1).join(', ') || 'none'}</small>
    </li>)}</ul>
    <small>Mapping rules v{mapping.mapper_version} · Sources verified {mapping.source_verified_on}</small>
  </div>
}
