// Public streaming control; actual kernel evidence shares the retained SDK command transport.
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
function need(value, code) { if (!value) throw new Error(code); }
function equal(a, b) { return JSON.stringify(a) === JSON.stringify(b); }
function integer(value) { return Number.isSafeInteger(value) && value >= 0; }
function keys(value, expected) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && equal(Object.keys(value).sort(), [...expected].sort());
}
function validate(value) {
  need(keys(value, ['version', 'complete', 'sampling', 'process', 'directory', 'inotify'])
    && value.version === 2 && value.complete === true, 'watch_observation_incomplete');
  const s = value.sampling;
  need(keys(s, ['attempts', 'incomplete']) && Number.isInteger(s.attempts)
    && s.attempts >= 1 && s.attempts <= 3 && Array.isArray(s.incomplete)
    && s.incomplete.length === s.attempts - 1
    && s.incomplete.every((item, index) => keys(item, ['attempt', 'reason'])
      && item.attempt === index + 1 && ['fd_disappeared', 'snapshot_changed'].includes(item.reason)),
  'watch_sampling_invalid');
  const p = value.process, d = value.directory;
  need(keys(p, ['pid', 'startTicks', 'uid', 'exePath', 'exeSHA256', 'exeDevice', 'exeInode'])
    && integer(p.pid) && p.pid > 0 && typeof p.startTicks === 'string'
    && /^[1-9][0-9]{0,19}$/.test(p.startTicks) && integer(p.uid)
    && p.exePath === '/usr/local/bin/envd'
    && typeof p.exeSHA256 === 'string' && /^[0-9a-f]{64}$/.test(p.exeSHA256)
    && integer(p.exeDevice) && integer(p.exeInode) && p.exeInode > 0, 'watch_process_identity_invalid');
  need(keys(d, ['path', 'deviceMajor', 'deviceMinor', 'inode'])
    && typeof d.path === 'string' && d.path.startsWith('/')
    && integer(d.deviceMajor) && integer(d.deviceMinor) && integer(d.inode) && d.inode > 0, 'watch_directory_invalid');
  need(Array.isArray(value.inotify) && value.inotify.length <= 256, 'watch_inventory_invalid');
  const fds = new Set();
  let previous = -1;
  for (const fd of value.inotify) {
    need(keys(fd, ['fd', 'marks']) && integer(fd.fd) && fd.fd > previous && !fds.has(fd.fd)
      && Array.isArray(fd.marks) && fd.marks.length <= 4096, 'watch_inventory_invalid');
    previous = fd.fd;
    fds.add(fd.fd);
    const descriptors = new Set();
    const targets = new Set();
    let lastDescriptor = -1;
    for (const mark of fd.marks) {
      need(keys(mark, ['watchDescriptor', 'deviceMajor', 'deviceMinor', 'inode', 'mask'])
        && Object.values(mark).every(integer) && mark.inode > 0
        && mark.watchDescriptor > lastDescriptor && !descriptors.has(mark.watchDescriptor), 'watch_inventory_invalid');
      const target = `${mark.deviceMajor}:${mark.deviceMinor}:${mark.inode}`;
      need(!targets.has(target), 'watch_inventory_invalid');
      targets.add(target);
      descriptors.add(mark.watchDescriptor);
      lastDescriptor = mark.watchDescriptor;
    }
  }
}
export function checkWatchStarted(before, active) {
  validate(before); validate(active);
  need(equal(before.process, active.process) && equal(before.directory, active.directory), 'watch_identity_changed');
  const baseline = new Map(before.inotify.map(fd => [fd.fd, fd]));
  const extras = active.inotify.filter(fd => !baseline.has(fd.fd));
  need(active.inotify.length === before.inotify.length + 1 && extras.length === 1
    && before.inotify.every(fd => active.inotify.some(other => equal(fd, other))), 'watch_active_delta_invalid');
  const marks = extras[0].marks, directory = before.directory;
  need(marks.length === 1 && marks[0].inode === directory.inode
    && marks[0].deviceMajor === directory.deviceMajor && marks[0].deviceMinor === directory.deviceMinor
    && marks[0].mask !== 0,
  'watch_attributable_mark_required');
  need(!before.inotify.some(instance => instance.marks.some(mark => mark.inode === directory.inode
    && mark.deviceMajor === directory.deviceMajor && mark.deviceMinor === directory.deviceMinor)),
  'watch_directory_already_watched');
}
export function checkWatchReclaimed(before, active, after) {
  checkWatchStarted(before, active); validate(after);
  need(equal(before.process, after.process) && equal(before.directory, after.directory), 'watch_identity_changed');
  need(equal(before.inotify, after.inotify), 'watch_kernel_resources_not_reclaimed');
}
function numeric(value, hex = false) {
  const result = BigInt(hex ? '0x' + value : value);
  // Never silently round a 64-bit kernel identity into a different JS number.
  need(result >= 0n && result <= BigInt(Number.MAX_SAFE_INTEGER), 'watch_observation_integer_unsafe');
  return Number(result);
}
function marksFromFdinfo(lines) {
  need(lines.join('\n').length + 1 <= 16384, 'watch_fdinfo_format_unknown');
  const headers = new Set(), marks = [];
  for (const line of lines) {
    if (line.startsWith('inotify ')) {
      const match = /^inotify wd:([0-9a-f]+) ino:([0-9a-f]+) sdev:([0-9a-f]+) mask:([0-9a-f]+) ignored_mask:([0-9a-f]+)(?: fhandle-bytes:([0-9a-f]+) fhandle-type:([0-9a-f]+) f_handle:([0-9a-f]+))?\s*$/.exec(line);
      need(match, 'watch_fdinfo_format_unknown');
      const wd = numeric(match[1], true), inode = numeric(match[2], true);
      const device = BigInt('0x' + match[3]), mask = numeric(match[4], true);
      need(wd > 0 && wd <= 0x7fffffff && inode > 0 && device <= 0xffffffffn
        && mask <= 0xffffffff && BigInt('0x' + match[5]) === 0n, 'watch_fdinfo_format_unknown');
      if (match[6] !== undefined) {
        need(BigInt(match[8].length) === 2n * BigInt('0x' + match[6]), 'watch_fdinfo_format_unknown');
      }
      marks.push({ watchDescriptor: wd, deviceMajor: Number(device >> 20n),
        deviceMinor: Number(device & 0xfffffn), inode, mask });
    } else {
      const match = /^(pos|flags|mnt_id|ino):\s+([0-9]+)$/.exec(line);
      need(match && !headers.has(match[1]) && (match[1] !== 'flags' || /^[0-7]+$/.test(match[2])),
        'watch_fdinfo_format_unknown');
      headers.add(match[1]);
    }
  }
  need(['pos', 'flags', 'mnt_id'].every(name => headers.has(name)), 'watch_fdinfo_format_unknown');
  return marks.sort((a, b) => a.watchDescriptor - b.watchDescriptor);
}
export function parseGuestObservation(text) {
  need(typeof text === 'string' && text.length <= 1048576 && /^[\x00-\x7f]*$/.test(text)
    && text.endsWith('\n'), 'watch_guest_output_invalid');
  const lines = text.slice(0, -1).split('\n');
  need(lines.length >= 5 && lines.at(-1) === 'DONE', 'watch_guest_output_invalid');
  const header = /^WATCH1 ([0-9a-f]{2,32768}) ([0-9a-f]{64})$/.exec(lines[0]);
  need(header && header[1].length % 2 === 0, 'watch_guest_output_invalid');
  const directory = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.from(header[1], 'hex'));
  need(directory.startsWith('/') && directory.length <= 4096 && directory.length > 1
    && !directory.endsWith('/') && !/[\x00-\x1f\x7f]/.test(directory)
    && directory.split('/').slice(1).every(part => part !== '' && part !== '.' && part !== '..'),
  'watch_guest_directory_invalid');
  const process = /^P ([0-9]{1,20}) ([0-9]{1,20}) ([0-9]{1,20}) ([0-9a-f]{64}) ([0-9]{1,20}) ([0-9]{1,20})$/.exec(lines[1]);
  const root = /^D ([0-9]{1,20}) ([0-9]{1,20})$/.exec(lines[2]);
  need(process && process[4] === header[2] && root, 'watch_guest_identity_invalid');
  const device = BigInt(root[1]);
  need(device <= 0xffffffffffffffffn, 'watch_guest_directory_invalid');
  const links = new Map(), inventory = [];
  let index = 3;
  while (index < lines.length - 1 && lines[index].startsWith('L ')) {
    const link = /^L ([0-9]{1,10}) (.+)$/.exec(lines[index++]);
    need(link && !links.has(numeric(link[1])), 'watch_guest_output_invalid');
    need(!(link[2].startsWith('anon_inode:') && link[2].includes('inotify'))
      || ['anon_inode:inotify', 'anon_inode:[inotify]'].includes(link[2]), 'watch_fdinfo_format_unknown');
    links.set(numeric(link[1]), link[2]);
  }
  need(links.size > 0 && links.size <= 256, 'watch_guest_output_invalid');
  const seen = new Set();
  while (index < lines.length - 1) {
    if (lines[index] === '') { index++; continue; }
    const record = /^F ([0-9]{1,10})$/.exec(lines[index++]);
    need(record, 'watch_guest_output_invalid');
    const fd = numeric(record[1]), start = index;
    need(!seen.has(fd) && ['anon_inode:inotify', 'anon_inode:[inotify]'].includes(links.get(fd)),
      'watch_guest_inventory_incomplete');
    seen.add(fd);
    while (index < lines.length - 1 && lines[index] !== 'E') index++;
    need(index < lines.length - 1, 'watch_guest_output_invalid');
    inventory.push({ fd, marks: marksFromFdinfo(lines.slice(start, index)) });
    index++;
  }
  need([...links].filter(([, target]) => ['anon_inode:inotify', 'anon_inode:[inotify]'].includes(target))
    .every(([fd]) => seen.has(fd)), 'watch_guest_inventory_incomplete');
  const value = { version: 2, complete: true, sampling: { attempts: 1, incomplete: [] },
    process: { pid: numeric(process[1]), startTicks: process[2], uid: numeric(process[3]),
      exePath: '/usr/local/bin/envd', exeSHA256: process[4],
      exeDevice: numeric(process[5]), exeInode: numeric(process[6]) },
    directory: { path: directory,
      deviceMajor: Number(((device >> 8n) & 0xfffn) | ((device >> 32n) & 0xfffff000n)),
      deviceMinor: Number((device & 0xffn) | ((device >> 12n) & 0xffffff00n)), inode: numeric(root[2]) },
    inotify: inventory.sort((a, b) => a.fd - b.fd) };
  validate(value);
  return value;
}
function incompleteReason(result) {
  if (result?.exitCode !== 75 || result.stdout !== '') return null;
  return ['fd_disappeared', 'snapshot_changed'].find(
    reason => result.stderr === `WATCH_READ_INCOMPLETE:${reason}\n`) ?? null;
}
export async function acquireWatchObservation(read) {
  const incomplete = [];
  for (;;) {
    let result;
    try { result = await read(); }
    catch (error) {
      if (!incompleteReason(error)) {
        if (incomplete.length) {
          error.watchSampling = { attempts: incomplete.length + 1, incomplete };
          error.stack += '\n' + JSON.stringify({ sampling: error.watchSampling });
        }
        throw error;
      }
      result = error;
    }
    const reason = incompleteReason(result);
    if (reason) {
      incomplete.push({ attempt: incomplete.length + 1, reason });
      if (incomplete.length === 3) {
        const error = new Error('watch_acquisition_unavailable');
        error.watchSampling = { attempts: 3, incomplete };
        // The bridge serializes stack privately; never include raw SDK bodies.
        error.stack += '\n' + JSON.stringify({ sampling: error.watchSampling });
        throw error;
      }
      await sleep(25);
      continue;
    }
    try {
      need(result.exitCode === 0 && result.stderr === '', 'watch_guest_observation_failed');
      const value = parseGuestObservation(result.stdout);
      value.sampling = { attempts: incomplete.length + 1, incomplete };
      validate(value);
      return value;
    } catch (error) {
      if (incomplete.length) {
        error.watchSampling = { attempts: incomplete.length + 1, incomplete };
        error.stack += '\n' + JSON.stringify({ sampling: error.watchSampling });
      }
      throw error;
    }
  }
}
async function observe(sandbox, fixture, payload, acquisitions) {
  need(typeof payload.watchFixture?.observerCommand === 'string', 'watch_observer_required');
  const value = await acquireWatchObservation(() =>
    sandbox.commands.run(payload.watchFixture.observerCommand,
      { user: 'root', timeoutMs: 10000, requestTimeoutMs: 10000 }));
  if (value.sampling.incomplete.length) acquisitions.push(value);
  need(value.directory.path === payload.watchFixture.directory
    && value.process.exeSHA256 === fixture.watchObserver.envdSHA256, 'watch_observation_subject_changed');
  return value;
}
async function closure(sandbox, fixture, payload, before, active, acquisitions) {
  const deadline = Date.now() + 4000;
  for (;;) {
    const after = await observe(sandbox, fixture, payload, acquisitions);
    try { checkWatchReclaimed(before, active, after); return after; }
    catch (error) {
      // Identity/incomplete observations are uncertainty, never a zero sample.
      if (error.message !== 'watch_kernel_resources_not_reclaimed' || Date.now() >= deadline) throw error;
      await sleep(100);
    }
  }
}
async function bounded(promise, milliseconds, code) {
  let timer;
  try {
    return await Promise.race([promise, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(code)), milliseconds);
    })]);
  } finally { clearTimeout(timer); }
}
export async function watchCycles(sandbox, fixture, payload) {
  need(payload.watchFixture?.directory === payload.root + '/watch', 'watch_fixture_required');
  const proofs = [];
  const command = async action => {
    const result = await sandbox.commands.run(payload.watchFixture.commands[action],
      { timeoutMs: 10000, requestTimeoutMs: 10000, user: 'user' });
    need(result.exitCode === 0 && result.stderr === '', 'watch_guest_action_failed');
  };
  for (const ending of ['stop', 'abort', 'deadline']) {
    const acquisitions = [];
    const controller = new AbortController();
    const events = [], exits = [];
    let resolveExit;
    const terminal = new Promise(resolve => { resolveExit = resolve; });
    let handle;
    let primary;
    try {
      await command('setup');
      const before = await observe(sandbox, fixture, payload, acquisitions);
      handle = await sandbox.files.watchDir(payload.watchFixture.directory, event => {
        need(typeof event.type === 'string' && typeof event.name === 'string', 'watch_event_invalid');
        events.push({ type: event.type, name: event.name });
      }, { user: 'user', requestTimeoutMs: 10000, timeoutMs: ending === 'deadline' ? 12000 : 30000,
        signal: controller.signal, onExit: error => {
          exits.push(error === undefined ? null : error.name); resolveExit();
        } });
      const active = await observe(sandbox, fixture, payload, acquisitions);
      checkWatchStarted(before, active);
      for (const [action, expected] of payload.watchFixture.actions) {
        const first = events.length;
        const phaseExpected = [...expected, ['create', 'barrier-' + action]];
        await command(action);
        await command('barrier-' + action);
        const deadline = Date.now() + 3000;
        while (!phaseExpected.every(([type, name]) => events.slice(first).some(event => event.type === type && event.name === name))) {
          need(exits.length === 0, 'watch_stream_ended_before_events');
          need(Date.now() < deadline, 'watch_event_barrier_timeout');
          await sleep(30);
        }
        await command('clear-' + action);
      }
      if (ending === 'stop') await bounded(handle.stop(), 10000, 'watch_stop_timeout');
      if (ending === 'abort') controller.abort();
      // stop() aborts only; the actual terminal callback is a separate barrier.
      await bounded(terminal, ending === 'deadline' ? 14000 : 10000, 'watch_exit_timeout');
      need(exits.length === 1 && exits[0] === (ending === 'stop' ? null : 'TimeoutError'), 'watch_terminal_mismatch');
      const after = await closure(sandbox, fixture, payload, before, active, acquisitions);
      handle = undefined;
      await command('cleanup');
      proofs.push({ interface: 'javascript_stream', ending, events, exits, before, active, after, acquisitions,
        observationTransport: 'same_retained_sdk_command_handle' });
    } catch (error) {
      primary = error;
      const retained = [...proofs.flatMap(proof => proof.acquisitions), ...acquisitions];
      if (retained.length) error.stack += '\nPrivate watch acquisitions: '
        + JSON.stringify(retained.map(point => point.sampling));
      throw error;
    } finally {
      try {
        if (handle) {
          await bounded(handle.stop(), 10000, 'watch_stop_timeout');
          await bounded(terminal, 10000, 'watch_exit_timeout');
        }
      } catch (error) {
        if (!primary) throw error;
        primary.stack += '\nwatch_stream_cleanup_failed';
      } finally { controller.abort(); }
    }
  }
  return proofs;
}
