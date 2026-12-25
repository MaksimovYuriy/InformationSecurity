import type { components } from './schema'
export type Models = components['schemas']
type Property = {
  description: string
  minimum: number
  maximum: number
  default: number
  maxItems: number
  maxLength: number
}
type Operation = {
  summary: string
  description: string
  parameters: { description: string }[]
  responses: Record<number, { description: string }>
  requestBody: {
    content: {
      'application/json': { examples: Record<string, { summary: string }> }
    }
  }
}
export type Schema = {
  paths: Record<string, Record<string, Operation>>
  components: {
    schemas: Record<string, { properties: Record<string, Property> }>
  }
}

export class Api {
  constructor(
    readonly docs: Schema,
    private token?: string,
  ) {}
  private async request<T>(
    path: string,
    body?: Models['ScanRequest'] | Models['Comparison'],
  ): Promise<T> {
    const response = await fetch(path, {
      method: body ? 'POST' : 'GET',
      headers: {
        ...(this.token
          ? { 'X-API-Key': this.token }
          : { 'X-Cloud-Audit-UI': '1' }),
        ...(body ? { 'Content-Type': 'application/json' } : {}),
      },
      body: JSON.stringify(body),
      cache: 'no-store',
      redirect: 'error',
      credentials: 'omit',
    })
    if (!response.ok) {
      const route = path
        .split('?')[0]
        .replace(
          /\/[0-9a-f]{32}(?=\/|$)/,
          path.startsWith('/scans/') ? '/{scan_id}' : '/{report_id}',
        )
      const reason =
        this.docs.paths[route]?.[body ? 'post' : 'get']?.responses[
          response.status
        ]?.description
      throw new Error(
        'HTTP ' +
          response.status +
          ' · ' +
          (reason || 'Не удалось выполнить запрос.'),
      )
    }
    return path.endsWith('/markdown')
      ? (response.text() as Promise<T>)
      : response.json()
  }
  providers = () => this.request<Models['Provider'][]>('/providers')
  buckets = (name: string) =>
    this.request<string[]>('/buckets?provider=' + encodeURIComponent(name))
  rules = () => this.request<string[]>('/rules')
  scan = (body: Models['ScanRequest']) =>
    this.request<Models['ScanResponse']>('/scans', body)
  saved = (id: string) => this.request<Models['ScanResponse']>('/scans/' + id)
  report = (id: string) =>
    this.request<Models['ReportResponse']>('/reports/' + id)
  markdown = (id: string) =>
    this.request<string>('/reports/' + id + '/markdown')
  history = (offset: number) =>
    this.request<Models['HistoryPage']>('/history?limit=10&offset=' + offset)
  compare = (pair: Models['Comparison']) =>
    this.request<Models['ReportComparison']>('/reports/compare', pair)
}
