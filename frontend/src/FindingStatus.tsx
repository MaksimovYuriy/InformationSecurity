import type { Models } from './api'
import { status } from './common'

const sources: Record<string, string> = {
  get_bucket_versioning: 'настроек версионирования',
  get_bucket_ownership_controls:
    'настроек владения объектами (Ownership Controls)',
  get_public_access_block: 'настроек блокировки публичного доступа',
  get_bucket_policy: 'политики бакета',
  get_bucket_acl: 'ACL бакета',
  get_object_acl: 'ACL объектов',
}

type Finding = Models['Finding'] | Models['ReportFinding']

function limitations(row: Finding) {
  const reasons = new Map<string, Set<string>>()
  function add(label: string, message: string) {
    if (!reasons.has(label)) reasons.set(label, new Set())
    reasons.get(label)!.add(message)
  }

  for (const item of row.evidence) {
    // Только запросы конфигурации выполняются от имени аудитора.
    const source = sources[item.source]
    if (!source) continue
    switch (item.observation_status) {
      case 'access_denied':
        add('Недостаточно прав', `Ключу аудитора отказано в чтении ${source}.`)
        break
      case 'unsupported':
        add('Не поддерживается', `Хранилище не поддерживает запрос ${source}.`)
        break
      case 'error':
        add(
          'Ошибка запроса',
          `Не удалось получить данные ${source}. Повторите аудит.`,
        )
        break
    }
  }
  if (row.limitations.includes('required_permissions_baseline_missing')) {
    add(
      'Не настроено',
      'Не задан перечень необходимых прав для сравнения с фактическими разрешениями.',
    )
  }
  if (
    row.limitations.includes('policy_data_or_conditions_not_resolved') &&
    !row.evidence.some(
      (item) =>
        item.source === 'get_bucket_policy' &&
        item.observation_status !== 'available',
    )
  ) {
    add(
      'Недостаточно данных',
      'Не удалось однозначно определить действие политики бакета.',
    )
  }
  return reasons
}

export function FindingStatus({ row }: { row: Finding }) {
  if (row.status !== 'insufficient_data') {
    return (
      <span className="badge" data-state={row.status}>
        {status(row.status)}
      </span>
    )
  }
  const reasons = limitations(row)
  const label =
    reasons.size > 1
      ? 'Несколько ограничений'
      : ([...reasons.keys()][0] ?? status(row.status))
  return (
    <>
      <span className="badge" data-state={row.status}>
        {label}
      </span>
      {[...reasons.values()]
        .flatMap((group) => [...group])
        .map((message) => (
          <span className="finding-note" key={message}>
            {message}
          </span>
        ))}
    </>
  )
}
