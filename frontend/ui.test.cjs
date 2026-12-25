const {test} = require('node:test')
const assert = require('node:assert/strict')
const {chromium} = require('playwright')

test('Аудит S3, отчёты, сравнение и правила', async t => {
  const browser = await chromium.launch({executablePath: process.env.CHROME})
  t.after(() => browser.close())
  const page = await (await browser.newContext()).newPage()
  page.setDefaultTimeout(4000)
  const base = process.env.UI_BASE ?? 'http://127.0.0.1:8080'
  const tunnel = process.env.UI_TUNNEL === '1'
  const firstRequest = tunnel ? page.waitForRequest(base+'/providers') : null
  await page.goto(base)
  const swagger = await page.context().newPage()
  await swagger.goto(base+"/docs")
  await swagger.locator(".swagger-ui .opblock").first().waitFor()
  await swagger.close()
  await page.locator("#root header").waitFor()
  if (tunnel) {
    await page.getByLabel('lab',{exact:true}).waitFor()
    assert.equal((await firstRequest).headers()['x-api-key'],undefined)
    assert.equal(await page.locator('#login').count(),0)
    assert.equal(await page.getByText('Выйти').count(),0)
    await page.reload()
  } else {
    await page.getByLabel('Ключ API').fill(process.env.UI_TEST_KEY ?? 'x'.repeat(40))
    await page.getByText('Подключиться', {exact:true}).click()
  }
  await page.getByLabel('lab', {exact:true}).check()
  const pending = new Promise(resolve => page.route(base+'/scans', resolve))
  await page.getByText('Запустить аудит', {exact:true}).click()
  await page.getByText('В процессе', {exact:true}).waitFor()
  const route = await pending
  assert.deepEqual(route.request().postDataJSON(), {provider:'vk_cloud', buckets:['lab'], max_objects:20})
  await route.fulfill({json:{id:'1'.repeat(32), incomplete:true, summary:{buckets_checked:1,violations:0},
    buckets:[{bucket:'lab', external_status:'incomplete', internal_status:'skipped', advice:[],
      external:{probes:['write','delete'].map(operation=>({
        operation, outcome:'not_tested', reason:'mutation_not_enabled'
      }))}}]}})
  await page.getByText('Неполный результат', {exact:true}).waitFor()
  assert.equal(await page.locator('.probe').count(),0)
  await page.getByText(/права на запись и удаление/i).waitFor()
  await page.setViewportSize({width:360,height:740})
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))

  const {paths} = await (await page.request.get(base+'/openapi.json')).json()
  const example = path => Object.values(Object.values(paths[path])[0].responses[200].content)[0].example
  const report = example('/reports/{report_id}')
  report.limitations_ru = ['Проверены только выбранные правила.']
  const ids = paths['/rules'].get.responses[200].content['application/json'].example
  const finding = report.results[0]
  report.results = ids.map(rule_id => ({...finding,rule_id}))
  const scan = example('/scans')
  scan.buckets[0].external_findings = report.results.filter(row => row.rule_id.startsWith('anonymous-'))
  const denied = {source:'get_bucket_versioning', observation_status:'access_denied'}
  const unsupported = {source:'get_public_access_block', observation_status:'unsupported'}
  function incomplete(id, evidence, limitations = []) {
    const row = report.results.find(r => r.rule_id === id)
    Object.assign(row, {status:'insufficient_data', evidence, limitations, advice:null,
      risk:{...row.risk,level:'unknown',score:null}})
  }
  incomplete('bucket-versioning-enabled',[denied])
  incomplete('bucket-acl-disabled',[{...denied,source:'get_bucket_ownership_controls'}])
  incomplete('anonymous-write',[unsupported])
  incomplete('anonymous-delete',[unsupported,{...denied,source:'get_bucket_policy'}])
  incomplete('excess-explicit-permissions',[],['required_permissions_baseline_missing'])
  incomplete('anonymous-list',[{source:'anonymous_list',observation_status:'access_denied'}])
  report.results.find(r=>r.rule_id==='anonymous-read').evidence.push(denied)
  const comparison = example('/reports/compare')
  const click = name => page.getByRole('button',{name,exact:true}).click()
  await page.unroute(base+'/scans')
  let full
  await page.route(base+'/scans', route => {
    full = route.request().postDataJSON()
    return route.fulfill({json:scan})
  })
  await page.route(base+'/history?*', route => route.fulfill({json:example('/history')}))
  await page.route(base+'/reports/'+report.id, route => route.fulfill({json:report}))
  await page.route(base+'/reports/'+report.id+'/markdown', route =>
    route.fulfill({body:example('/reports/{report_id}/markdown')}))
  await page.route(base+'/reports/compare', route => route.fulfill({json:comparison}))

  await click('Новый аудит')
  await page.getByLabel('lab',{exact:true}).check()
  await page.locator('#mode').selectOption('full')
  await page.getByLabel('Идентификатор ключа S3',{exact:true}).fill('synthetic')
  await page.getByLabel('Секретный ключ S3',{exact:true}).fill('test')
  await click('Запустить аудит')
  await page.getByRole('heading',{name:'Анонимные запросы'}).waitFor()
  await page.getByText('Доступ разрешён · HTTP 206',{exact:true}).waitFor()
  await page.getByText('Внутренние правила',{exact:true}).waitFor()
  assert.equal(await page.getByText('Только в CLI',{exact:true}).count(),0)
  const tables = page.locator('.checks')
  assert.equal(await tables.first().locator('tbody tr').count(),2)
  assert.equal(await tables.last().locator('tbody tr').count(),8)
  const badges = await tables.last().locator('.badge').allTextContents()
  assert.deepEqual(badges,['Недостаточно прав','Нарушение','Недостаточно данных',
    'Не поддерживается','Несколько ограничений','Нарушение','Не настроено','Недостаточно прав'])
  await tables.last().getByText(/Ключу аудитора отказано.*версионирования/).waitFor()
  for(const name of ['Разрешения на анонимную запись','Разрешения на анонимное удаление']){
    assert.equal(await tables.first().getByText(name).count(),0)
    assert.equal(await tables.last().getByText(name).count(),1)
  }
  assert.equal(await page.locator('.checks').first().getByText('Чтение объектов без подписи').count(),1)
  assert.equal(await page.getByText('Как исправить',{exact:true}).count(),1)
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
  await click('Открыть отчёт')
  await page.getByText(/Ключу аудитора отказано.*версионирования/).waitFor()
  await page.getByText(/Ограничения проверки/).click()
  await page.getByText('Проверены только выбранные правила.',{exact:true}).waitFor()
  await page.getByText('Риск и доказательства',{exact:true}).first().click()
  await page.getByText('Источник данных',{exact:true}).first().waitFor()
  assert.equal(await page.locator('main pre:visible').count(),0)
  assert.deepEqual(full.credentials,{access_key_id:'synthetic',secret_access_key:'test'})
  const download = page.waitForEvent('download')
  await click('Скачать Markdown')
  assert.equal((await download).suggestedFilename(),report.id+'.md')
  await click('История')
  await click('До')
  await click('К сравнению')
  assert.equal(await page.locator('#before_id').inputValue(),comparison.before_id)
  await page.locator('#after_id').fill(comparison.after_id)
  await click('Сравнить')
  await page.getByText('Отчёты сопоставимы',{exact:true}).waitFor()
  await page.getByText('Повторная проверка подтвердила устранение проблемы.',{exact:true}).waitFor()
  await click('Правила')
  await page.getByText('Чтение объектов без подписи',{exact:true}).waitFor()
  if (!tunnel) {
    await click('Выйти')
    await page.getByLabel('Ключ API').waitFor()
  }
})
