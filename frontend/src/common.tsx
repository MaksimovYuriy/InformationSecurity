import { createContext, useContext } from 'react'
import type { Api } from './api'
export type Run = (work: () => Promise<void>, label?: string) => void
export const Session = createContext<{ api: Api; run: Run } | null>(null)
export const useSession = () => useContext(Session)!

export function Heading({ path }: { path: string }) {
  const { api } = useSession()
  const operation = Object.values(api.docs.paths[path])[0]
  return (
    <>
      <h1>{operation.summary}</h1>
      <p>{operation.description.split('\n\n')[0].replace(/[*\x60]/g, '')}</p>
    </>
  )
}
export function Raw({
  data,
  title = 'Исходные данные (JSON)',
}: {
  data: unknown
  title?: string
}) {
  return (
    <details>
      <summary>{title}</summary>
      <pre>{JSON.stringify(data, null, 2)}</pre>
    </details>
  )
}
export function IdField({
  name,
  title,
  hint,
  value,
}: {
  name: string
  title: string
  hint: string
  value?: string
}) {
  return (
    <>
      <label htmlFor={name}>{title}</label>
      <input
        id={name}
        name={name}
        required
        pattern="[0-9a-f]{32}"
        defaultValue={value}
      />
      <p>{hint}</p>
    </>
  )
}
const labels: Record<string, string> = {
  confirmed_violation: 'Нарушение',
  potential_risk: 'Возможный риск',
  passed: 'Пройдено',
  insufficient_data: 'Недостаточно данных',
  not_applicable: 'Неприменимо',
  new: 'Новая находка',
  persisted: 'Сохраняется',
  resolved: 'Устранено',
  unchanged: 'Без изменений',
  unverified: 'Не подтверждено',
  demo: 'Демонстрация',
  none: 'Нет',
  unknown: 'Не определён',
  low: 'Низкий',
  medium: 'Средний',
  high: 'Высокий',
  critical: 'Критический',
  complete: 'Завершено',
  incomplete: 'Неполный результат',
  partial: 'Частично',
  skipped: 'Пропущено',
  failed: 'Ошибка',
}
export const status = (key: string) => labels[key] ?? key
