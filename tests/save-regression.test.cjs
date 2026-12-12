const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { createCipheriv } = require('node:crypto');
const vm = require('node:vm');

// Load the page's scripts in document order with a minimal DOM.
const html = readFileSync(join(__dirname, '../index.html'), 'utf8');
const source = [...html.matchAll(/<script src="([^"]+)"><\/script>/g)]
  .map(([, path]) => readFileSync(join(__dirname, '..', path), 'utf8'))
  .join('\n').split('// Boot')[0];

function app() {
  const elements = new Map();
  const document = {
    getElementById(id) {
      if (!elements.has(id)) elements.set(id, {
        value: '', checked: false, style: {}, textContent: '', clicks: 0,
        events: {}, addEventListener(type, callback) { this.events[type] = callback; },
        click() { this.clicks++; },
      });
      return elements.get(id);
    },
    addEventListener() {},
  };
  const context = vm.createContext({
    document, window: {}, console, TextDecoder, TextEncoder, Uint8Array,
    atob, setInterval, clearInterval, setTimeout, clearTimeout,
  });
  vm.runInContext(source + '\nrenderSaveSummary = updateFilterCounts = renderFishList = () => {};', context);
  return {
    context, document,
    run: code => vm.runInContext(code, context),
    load(file, handle = null) { context.file = file; context.handle = handle; return this.run('loadFromFile(file, handle)'); },
  };
}

function file(data, name = 'user1.json', lastModified = 1) {
  const bytes = new TextEncoder().encode(JSON.stringify(data));
  return { name, lastModified, arrayBuffer: async () => bytes.buffer };
}
const save = { playerData: { ReelbugsDeposited: { savedData: [] }, Collectables: { savedData: [] } } };

test('decoder reads JSON with BOM, AES Base64 and NRBF wrapped AES data', () => {
  const a = app();
  const plain = JSON.stringify(save);
  const cipher = createCipheriv('aes-256-ecb', Buffer.from('UKu52ePUBwetZ9wNX88o54dnfKRu0T1l'), null);
  const b64 = Buffer.concat([cipher.update(plain), cipher.final()]).toString('base64');
  const header = Buffer.alloc(22); header[1] = 1; header[17] = 6;
  const length = []; let n = b64.length;
  do { length.push((n & 127) | (n > 127 ? 128 : 0)); n >>>= 7; } while (n);
  for (const bytes of [Buffer.from('\ufeff \n' + plain), Buffer.from(b64), Buffer.concat([header, Buffer.from(length), Buffer.from(b64), Buffer.from([11])])]) {
    a.context.bytes = bytes;
    assert.equal(a.run('JSON.stringify(SaveDecoder.parseSaveBuffer(bytes))'), plain);
  }
});

test('invalid imports preserve the previous save and file binding', async () => {
  const a = app(), handle = {};
  await a.load(file(save), handle);
  a.context.expectedHandle = handle;
  for (const invalid of [{}, { playerData: [] }, { playerData: null }, { playerData: { Tools: { savedData: {} } } }, { playerData: { Collectables: { savedData: 42 } } }]) {
    await assert.rejects(a.load(file(invalid, 'invalid.json')));
    assert.equal(a.run('saveState.fileName'), 'user1.json');
    assert.equal(a.run('activeFileHandle === expectedHandle'), true);
  }
});

test('deposited, bag and uncaught states use valid fish amounts', async () => {
  const a = app();
  const ids = a.run('FISHING_DATA.fish.slice(0, 3).map(f => f.id)');
  await a.load(file({ playerData: {
    ReelbugsDeposited: { savedData: [{ Name: ids[0], Data: { IsDeposited: true } }] },
    Collectables: { savedData: [{ Name: ids[1], Data: { Amount: 2 } }, { Name: ids[2], Data: { Amount: 'bad' } }] },
  } }));
  assert.equal(a.run('FISHING_DATA.fish.slice(0,3).map(getFishStatus).join(",")'), 'deposited,bag,uncaught');
});

test('snapshot refresh asks to select a fresh file instead of rereading stale bytes', async () => {
  const a = app();
  await a.load(file(save));
  await a.run('refreshSave(false)');
  assert.equal(a.document.getElementById('fileInput').clicks, 1);
  assert.match(a.document.getElementById('refreshStatus').textContent, /快照/);
});

test('clearing or loading a new save invalidates an in-flight read', async () => {
  const a = app(); let finish;
  const pending = a.load({ name: 'slow.json', arrayBuffer: () => new Promise(resolve => { finish = resolve; }) });
  a.document.getElementById('clearSaveBtn').events.click({ stopPropagation() {} });
  finish(await file(save).arrayBuffer()); await pending;
  assert.equal(a.run('saveState'), null);

  const older = a.load({ name: 'older.json', arrayBuffer: () => new Promise(resolve => { finish = resolve; }) });
  await a.load(file(save, 'newer.json'));
  finish(await file(save).arrayBuffer()); await older;
  assert.equal(a.run('saveState.fileName'), 'newer.json');
});

test('refresh reads the current handle once and cannot restore a cleared save', async () => {
  const a = app(); let finish, reads = 0;
  const handle = { getFile() { reads++; return new Promise(resolve => { finish = resolve; }); } };
  await a.load(file(save), handle);
  const pending = a.run('refreshSave(true)');
  await a.run('refreshSave(true)');
  assert.equal(reads, 1);
  a.document.getElementById('clearSaveBtn').events.click({ stopPropagation() {} });
  finish(file(save, 'stale.json', 2)); await pending;
  assert.equal(a.run('saveState'), null);
  assert.equal(a.run('refreshInProgress'), false);
});

test('permission loss stops automatic refresh and provides a visible reason', async () => {
  const a = app();
  await a.load(file(save), { queryPermission: async () => 'denied' });
  a.run('autoRefreshTimer = setInterval(() => {}, 5000)');
  a.document.getElementById('autoRefreshChk').checked = true;
  await a.run('refreshSave(true)');
  assert.equal(a.run('autoRefreshTimer'), null);
  assert.equal(a.document.getElementById('autoRefreshChk').checked, false);
  assert.match(a.document.getElementById('refreshStatus').textContent, /权限/);
});

test('without a save collection status is unknown, not uncaught', () => {
  const a = app();
  assert.equal(a.run('getFishStatus(FISHING_DATA.fish[0])'), 'unknown');
});

test('spot filtering requires the selected region and lure on the same spot', () => {
  const a = app();
  a.run(`filterState.zone = 'north'; filterState.lure = 'lava';`);
  a.context.fish = { requiredLureType: -1 };
  a.context.spot = { mapGroupId: 'north', isLava: false, reqLure: -1 };
  assert.equal(a.run('matchesSpot(fish, spot)'), false);
  a.context.spot = { mapGroupId: 'south', isLava: true, reqLure: -1 };
  assert.equal(a.run('matchesSpot(fish, spot)'), false);
  a.context.spot = { mapGroupId: 'north', isLava: true, reqLure: -1 };
  assert.equal(a.run('matchesSpot(fish, spot)'), true);
});

test('locked bait does not implicitly hide spots; explicit bait filters still apply', async () => {
  const a = app();
  await a.load(file({playerData:{Tools:{savedData:[{Name:'Linecaster',Data:{IsUnlocked:true}}]},hasLavaLure:false,HasLocketLure:false}}));
  a.context.fish = {requiredLureType:2};
  a.context.spot = {mapGroupId:'north',isLava:false,reqLure:-1};
  assert.equal(a.run('spotLure(fish, spot)'), 'life');
  assert.equal(a.run('matchesSpot(fish, spot)'), true);
  a.context.fish = {requiredLureType:-1};
  assert.equal(a.run('matchesSpot(fish, spot)'), true);
  a.context.spot.isLava = true;
  assert.equal(a.run('matchesSpot(fish, spot)'), true);
  a.run("filterState.lure = 'normal'");
  assert.equal(a.run('matchesSpot(fish, spot)'), false);
  a.run("filterState.lure = 'life'");
  a.context.fish = {requiredLureType:2};
  assert.equal(a.run('matchesSpot(fish, spot)'), true);
});

test('recommendations exclude acquired fish, separate bait pools and rank conditional spots last', async () => {
  const a = app();
  await a.load(file(save));
  a.context.sample = [
    {id:'a',requiredLureType:-1,spots:[{spotId:'one',mapGroupId:'north',pct:30,isActive:true,isLava:false}]},
    {id:'b',requiredLureType:-1,spots:[{spotId:'one',mapGroupId:'north',pct:20,isActive:true,isLava:false}]},
    {id:'c',requiredLureType:2,spots:[{spotId:'one',mapGroupId:'north',pct:80,isActive:true,isLava:false}]},
    {id:'d',requiredLureType:-1,spots:[{spotId:'two',mapGroupId:'north',pct:90,isActive:false,isLava:false}]},
  ];
  a.run("saveState.bagMap.set('b',1)");
  const result = JSON.parse(a.run('JSON.stringify(collectSpots(sample, true))'));
  assert.equal(result.length, 3);
  assert.equal(result[0].lure, 'life');
  assert.equal(result[1].probability, 30);
  assert.equal(result[2].spotId, 'two');
  a.run("interactionState.target='b'");
  assert.equal(a.run('collectSpots(sample,true)[0].probability'), 20);
});

test('count-first recommendation favors coverage while a specific target keeps probability order', () => {
  const a = app();
  a.context.sample = [
    {id:'a',requiredLureType:-1,spots:[{spotId:'one',mapGroupId:'north',pct:30,isActive:true,isLava:false},{spotId:'two',mapGroupId:'north',pct:80,isActive:true,isLava:false}]},
    {id:'b',requiredLureType:-1,spots:[{spotId:'one',mapGroupId:'north',pct:20,isActive:true,isLava:false}]},
  ];
  assert.equal(a.run('collectSpots(sample,true)[0].spotId'), 'two');
  a.run("interactionState.ranking='count'");
  assert.equal(a.run('collectSpots(sample,true)[0].spotId'), 'one');
  a.run("interactionState.target='a'");
  assert.equal(a.run('collectSpots(sample,true)[0].spotId'), 'two');
});
