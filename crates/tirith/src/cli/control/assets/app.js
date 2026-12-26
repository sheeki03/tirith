'use strict';
(() => {
  const content = document.querySelector('#content');
  const notice = document.querySelector('#notice');
  const dialog = document.querySelector('#operation-dialog');
  const operationContent = document.querySelector('#operation-content');
  const operationActions = document.querySelector('#operation-actions');
  // The launch URL carries a single-use sign-in code; it is exchanged once for
  // this tab's session and removed from the address bar and history.
  const code = new URLSearchParams(location.hash.slice(1)).get('code') || '';
  history.replaceState(null, '', location.pathname);
  let token = '', csrf = '', currentPage = 'overview', generation = 0, dialogGeneration = 0, activeOperation = null, pollTimer = null, pendingPlan = null, planRequest = null, threatDbRefresh = null, opener = null, settingsChanged = false;
  const pages = {
    overview: ['Overview', 'What is set up on this computer, and what is missing.'],
    activity: ['Activity', 'The commands that Tirith checked, and what it did.'],
    protection: ['Protection', 'Choose how strict Tirith is.'],
    exceptions: ['Exceptions', 'What you allow although a rule would stop it.'],
    integrations: ['Integrations', 'Connect Tirith to your terminal and your coding agents.'],
    settings: ['Settings', 'Version, updates, threat database and saved changes.']
  };
  function element(tag, text, className) { const node = document.createElement(tag); if (text instanceof Node) node.append(text); else if (text !== undefined) node.textContent = text; if (className) node.className = className; return node; }
  // `words` between backticks become code. Everything goes in as text, never as HTML.
  function rich(text) { const node = document.createDocumentFragment(); text.split('`').forEach((part, index) => node.append(index % 2 ? element('code', part) : part)); return node; }
  function button(text, fn, className = '') {
    const node = element('button', text, className); node.type = 'button';
    node.addEventListener('click', async () => {
      if (!dialog.contains(node)) opener = node;
      const focused = document.activeElement === node; node.disabled = true;
      try { await fn(); } catch (error) { showError(error); }
      finally { node.disabled = false; if (focused && node.isConnected && document.activeElement === document.body) node.focus({ preventScroll: true }); }
    });
    return node;
  }
  function badge(text, kind = '') { return element('span', String(text).replace(/[_-]/g, ' '), `badge${kind ? ` ${kind}` : ''}`); }
  // API values can be any text, so a name such as "constructor" must not find anything.
  function lookup(table, key, otherwise) { return Object.prototype.hasOwnProperty.call(table, key) ? table[key] : otherwise; }
  function amount(number, one, many) { return `${Number(number).toLocaleString('en')} ${number === 1 ? one : many}`; }
  function listed(names) { return names.length < 2 ? names.join('') : `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`; }
  function panel(title) { const node = element('section', undefined, 'panel'); if (title) node.append(element('h2', title)); return node; }
  function paragraph(text, className) { return element('p', text, className); }
  function rawDetails(title, value) { const node = element('details'); node.append(element('summary', title), element('pre', JSON.stringify(value, null, 2))); return node; }
  function row(title, detail, status, actions = []) { const node = element('div', undefined, 'row'); const copy = element('div'); copy.append(element('strong', title), element('small', detail)); node.append(copy); if (status) node.append(status instanceof Node ? status : badge(status)); if (actions.length) { const group = element('div', undefined, 'actions'); group.append(...actions); node.append(group); } return node; }
  function commandRow(title, detail, command, status) {
    const code = element('code', command, 'command');
    const copy = button('Copy command', async () => {
      try { await navigator.clipboard.writeText(command); copy.textContent = 'Copied'; setTimeout(() => { copy.textContent = 'Copy command'; }, 3000); }
      catch { const range = document.createRange(); range.selectNodeContents(code); const selection = getSelection(); selection.removeAllRanges(); selection.addRange(range); throw new Error('Copy is unavailable here; the command is selected for manual copying.'); }
    });
    copy.setAttribute('aria-description', command);
    const node = row(title, detail, status, [copy]); node.firstChild.append(code); return node;
  }
  function showError(error) { notice.textContent = error.message || String(error); notice.hidden = false; }
  async function api(path, body, showDiagnostics = true, timeout = 35000) {
    const controller = new AbortController(); const timer = setTimeout(() => controller.abort(), timeout);
    try {
      const response = await fetch(path, { method: body === undefined ? 'GET' : 'POST', cache: 'no-store', credentials: 'omit', redirect: 'error', signal: controller.signal,
        headers: { Authorization: `Bearer ${token}`, ...(body === undefined ? {} : { 'Content-Type': 'application/json', 'X-Tirith-CSRF': csrf }) },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
      const value = await response.json();
      if (!response.ok) { if (response.status === 401) document.querySelector('#session-state').textContent = 'Signed out. Run tirith dashboard again.'; throw Object.assign(new Error(value.error || 'Local request failed'), { refused: response.status < 500, diagnostics: value.diagnostics || [] }); }
      if (showDiagnostics && value.diagnostics?.length) showError(new Error(value.diagnostics.join('\n')));
      return value;
    } catch (error) { if (error.name === 'AbortError') throw new Error('The answer took too long. A change that you sent may still be running: look at Saved changes in Settings before you try again.'); throw error; }
    finally { clearTimeout(timer); }
  }
  // Bash, Zsh and Fish have a reviewed plan here. For the others the page shows the command.
  const plannedShells = ['bash', 'zsh', 'fish'];
  const profileNames = { comfortable: 'Comfortable', balanced: 'Balanced', strict: 'Strict' };
  const correctFirst = 'Correct the policy file first.';
  function policyUnreadable(policy) { return policy.source_path === 'fail-closed'; }
  function onWindows(state) { return /^([a-z]:|\\\\)/i.test(state.project || ''); }
  // Hooks leave no record on Windows, so the program sends no count there.
  function cannotCount(state) { return !state.terminals; }
  // Tirith cannot set up the Bash that comes with Git for Windows. Elsewhere
  // both names of PowerShell stand for the same start-up file.
  function shellsOf(state) { return (state.shells || []).filter(shell => onWindows(state) ? !plannedShells.includes(shell.shell) : shell.shell !== 'powershell'); }
  function profileInUse(policy) { const name = (policy.resolution?.requested_profile || policy.policy?.protection_profile)?.name; return lookup(profileNames, name) ? name : ''; }
  function managingPolicy(policy) { const authority = policy.personal_controls?.strict_warn?.personal_authority; return authority?.state === 'overridden' ? policySource(authority.governing_source) : ''; }
  // The note of the service has the reason and the next step.
  function brokenReason(shell) { return shell.note || `The start-up file of ${shell.name} names Tirith, but Tirith does not start from it.${shell.command ? ' The command below repairs it.' : ''}`; }
  function shellLimit(shell) {
    if (shell.note) return shell.note;
    if (shell.shell === 'nushell') return 'In Nushell Tirith can only warn. It cannot block.';
    if (shell.reach === 'warns_only') return `In this ${shell.name} Tirith can only warn, not block. Run \`tirith doctor\` in ${shell.name} to see why.`;
    if (shell.reach === 'not_tested') return `${shell.name} only warns until a self-test has shown that Tirith can block there. The test runs when you set up ${shell.name}, or when you run \`tirith doctor\` in it.`;
    return '';
  }
  // The start-up file can be right and still never run: Windows PowerShell can
  // refuse every script. This page cannot see that, so it names the sign.
  function scriptsDisabled() {
    return commandRow('If a new Windows PowerShell window says that running scripts is disabled', 'Then Tirith is not active there. This command lets PowerShell run the scripts on this computer, so also your start-up file. Scripts from the internet still need a signature. Open a new window afterwards.', 'Set-ExecutionPolicy -Scope CurrentUser RemoteSigned');
  }
  async function overview() {
    const [state, policy, fresh] = await Promise.all([api('/api/state'), api('/api/policy'), api('/api/freshness')]);
    const steps = [terminalStep(state, policy), strictnessStep(state, policy), threatDbStep(fresh, policy), agentsStep(state.agents || [])];
    const finished = steps.every(step => step.done);
    const setup = panel('Your setup');
    if (finished) setup.append(row('How strict', 'A project or your organization can make this stricter.', lookup(profileNames, profileInUse(policy), managingPolicy(policy) ? 'Set by your organization' : 'Your own settings')),
      row('Threat database', threatDbText(fresh), threatDbBadge(fresh)));
    if (state.outdated_daemon) setup.append(row('Tirith daemon', `It is still ${state.outdated_daemon}, so Tirith does not use its answers.`, badge('Restart needed', 'warning'), [button('Open Settings', () => navigate('settings'))]));
    setup.append(row('Project folder', state.project));
    if (state.audit_recording) setup.append(row('Log of checks', state.audit_recording.detail, recordingBadge(state.audit_recording), [button('Open Activity', () => navigate('activity'))]));
    return [headlinePanel(state, policy), getStartedPanel(steps, finished), setup, projectReviewPanel(), npmArtifactPanel(), rawDetails('All policy details', policy)];
  }
  function recordingBadge(recording) {
    if (recording.log_obstacle || recording.state === 'failure_observed') return badge('Problem', 'warning');
    return recording.state === 'disabled' ? badge('Off') : badge('No problem seen');
  }
  // A loaded hook is a fact about an open terminal. It never proves that Tirith can block there.
  function headlinePanel(state, policy) {
    const hero = panel(); hero.classList.add('hero');
    const show = (title, ...texts) => hero.append(element('h2', title), ...texts.filter(Boolean).map(text => paragraph(rich(text))));
    const shells = shellsOf(state); const working = shells.filter(shell => shell.state === 'set_up'); const broken = shells.filter(shell => shell.state === 'broken');
    const { current = 0, stale = 0, more_possible: more = false } = state.terminals || {};
    const older = stale ? `${amount(stale, 'open terminal still uses', 'open terminals still use')} an older Tirith hook. Close ${stale === 1 ? 'it' : 'them'} and open a new one.` : '';
    const limits = working.map(shellLimit).filter(Boolean).join(' '); const usual = shells.find(shell => shell.usual);
    const usualOff = working.length && usual && usual.state !== 'set_up' ? `${usual.name}, your usual shell, does not start Tirith.` : '';
    const damaged = broken.length ? `The start-up ${broken.length === 1 ? 'file' : 'files'} of ${listed(broken.map(shell => shell.name))} ${broken.length === 1 ? 'names Tirith, but does' : 'name Tirith, but do'} not start it.` : '';
    if (policyUnreadable(policy)) {
      hero.classList.add('problem'); const open = current + stale; const active = working.length || open;
      show(`Tirith cannot read your policy${working.some(shell => shell.reach === 'blocks') ? ', so it refuses every command' : ''}`,
        working.length ? '' : open ? `${amount(open, 'open terminal has', 'open terminals have')} loaded Tirith and can refuse every command. No start-up file starts Tirith, so a new terminal runs without it.` : 'No shell starts Tirith, so it does not check the commands that you type.', damaged, usualOff, limits,
        `Usually a policy file has a mistake, for example an empty name under \`internal_package_names\`. The message at the top of this page has the details.${active ? ' Correct the file in an editor that you do not start from a terminal with Tirith.' : ''}`);
      hero.append(commandRow('Find the mistake', `${active ? 'Run this in a terminal where Tirith is not active. ' : ''}It names the field or the line. If it finds nothing, add the path of the file that the message at the top names.`, 'tirith policy validate'));
      return hero;
    }
    if (current) {
      show(`Tirith is running in ${more ? 'at least ' : ''}${amount(current, 'open terminal', 'open terminals')}`, `${current === 1 ? 'It has' : 'They have'} loaded the current Tirith hook.`, older, working.length ? '' : 'No start-up file starts Tirith yet, so a new terminal runs without it.', usualOff, limits);
    } else if (!working.length) {
      hero.classList.add('problem');
      show('Tirith is not set up in your terminal yet', 'Tirith is installed, but no shell starts it. It does not check the commands that you type.', damaged, older);
      return hero;
    } else if (cannotCount(state)) {
      show(`${listed(working.map(shell => shell.name))} ${working.length === 1 ? 'starts' : 'start'} Tirith in a new terminal`, 'Terminals that you opened before the setup do not use it. This page cannot count the terminals that use Tirith here.', usualOff, limits);
      if (working.some(shell => shell.shell === 'powershell')) hero.append(scriptsDisabled());
    } else {
      show('Almost done: open a new terminal', `Tirith is in the start-up file of ${listed(working.map(shell => shell.name))}. Terminals that were already open do not use it yet.`, older, usualOff, limits);
      hero.append(button('Check again', () => navigate('overview'), 'primary'));
    }
    if (working.some(shell => plannedShells.includes(shell.shell))) hero.append(commandRow('See Tirith block a harmless test command', 'Only this test shows that Tirith can block in a terminal. Run it there: it explains three short steps.', 'tirith doctor --verify-shell'));
    return hero;
  }
  function stepList(steps) {
    const list = element('ol', undefined, 'steps'); list.setAttribute('role', 'list');
    steps.forEach((step, index) => {
      const item = element('li'); const mark = element('span', step.done ? '✓' : String(index + 1), step.done ? 'step done' : 'step'); mark.setAttribute('aria-hidden', 'true');
      item.append(mark, step.body); list.append(item);
    });
    return list;
  }
  function getStartedPanel(steps, finished) {
    const section = panel(finished ? '' : 'Get started');
    const list = stepList(steps.map(step => {
      const status = step.done ? badge('Done', 'ok') : badge('To do', 'warning');
      const body = step.command ? commandRow(step.title, step.detail, step.command, status) : row(step.title, step.detail, status, step.action ? [step.action] : []);
      if (step.note) body.firstChild.append(step.note);
      return { done: step.done, body };
    }));
    if (!finished) { section.append(list); return section; }
    const details = element('details', undefined, 'plain'); details.append(element('summary', `Get started: all ${steps.length} steps are done`), list); section.append(details); return section;
  }
  function terminalStep(state, policy) {
    const shells = shellsOf(state); const working = shells.filter(shell => shell.state === 'set_up');
    const missing = shells.find(shell => shell.usual && shell.state !== 'set_up') || shells.find(shell => shell.state === 'broken'); const title = 'Your terminal';
    if (working.length && !missing) return { title, done: true, detail: `${listed(working.map(shell => shell.name))} ${working.length === 1 ? 'starts' : 'start'} Tirith.` };
    const shell = missing || shells[0];
    if (!shell) return { title, detail: 'Tirith found no shell that it can set up. This command says more.', command: 'tirith doctor' };
    const others = working.length ? `${listed(working.map(entry => entry.name))} ${working.length === 1 ? 'starts' : 'start'} Tirith, but ${shell.name}${shell.usual ? ', your usual shell,' : ''} does not. ` : '';
    if (policyUnreadable(policy)) return { title, detail: `${others}${correctFirst} Then set up ${shell.name}.` };
    if (shell.state === 'broken') return { title, detail: rich(`${others}${brokenReason(shell)}${shell.command ? ' Then open a new terminal.' : ''}`), command: shell.command };
    if (!shell.command) return { title, detail: rich(`${others}${shell.note || `Tirith cannot set up ${shell.name} by itself.`}`) };
    if (!plannedShells.includes(shell.shell)) return { title, detail: `${others}This command adds Tirith to the start-up file of ${shell.name}. Then open a new terminal.`, command: shell.command };
    // A saved policy or a managing one stays as it is: then only the shell is set up.
    const shellOnly = state.account_policy_saved || managingPolicy(policy);
    return { title, detail: `${others}Adds Tirith to the start-up file of ${shell.name}${shellOnly ? '' : ' and saves the Balanced profile'}. You see every change first, and you can undo it.`,
      action: button(`Set up ${shell.name}`, () => plan(shellOnly ? { kind: 'shell', change: { action: 'install', shell: shell.shell, force: false } }
        : { kind: 'recommended_setup', change: { shell: shell.shell, profile: 'balanced', claude_code: false } }), 'primary') };
  }
  function strictnessStep(state, policy) {
    const title = 'How strict'; const managed = managingPolicy(policy); const name = profileInUse(policy);
    if (policyUnreadable(policy)) return { title, detail: `${correctFirst} The command above names the field or the line.` };
    if (managed) return { title, done: true, detail: `Set by ${managed}.` };
    if (state.account_policy_saved) return { title, done: true, detail: name ? `${profileNames[name]} is in use.` : 'You use your own settings.' };
    return { title, detail: 'Balanced is a good choice for most people: it blocks dangerous commands and asks before a few risky ones. Until you choose, Tirith uses its built-in settings.', action: button('Choose how strict', () => navigate('protection')) };
  }
  function threatDbStep(fresh, policy) {
    const title = 'List of known malicious packages and sites';
    if (threatDbStatus(fresh) === 'ok') return { title, done: true, detail: threatDbText(fresh) };
    if (policyUnreadable(policy)) return { title, detail: `${threatDbText(fresh)} ${correctFirst}` };
    const refresh = threatDbButton(fresh.installed ? 'Refresh the list' : 'Download the list', () => navigate('overview'));
    return { title, detail: threatDbText(fresh), action: refresh.action, note: refresh.state };
  }
  function agentsStep(agents) {
    const title = 'Coding agents'; if (!agents.length) return { title, done: true, detail: 'Tirith found no coding agent on this computer or in this project.' };
    const ready = agents.filter(agent => agent.state === 'set_up').length; const outdated = agents.filter(agent => agent.state === 'outdated').length;
    const asking = [...new Set(agents.filter(agent => agent.reach === 'on_request' && agent.state !== 'not_set_up').map(agent => agent.name))];
    const limit = asking.length ? ` ${listed(asking)} can use Tirith's tools, but Tirith does not check every command that ${asking.length === 1 ? 'it runs' : 'they run'}.` : '';
    return { title, done: ready === agents.length, detail: `${ready} of ${agents.length} set up.${outdated ? ` ${amount(outdated, 'needs', 'need')} an update.` : ''}${limit}`, action: button('Open Integrations', () => navigate('integrations')) };
  }
  function npmArtifactPanel() {
    const section = panel('Inspect a local npm package');
    const current = field('npm tarball in this project', 'text', '', 'artifacts/package.tgz');
    const previous = field('Previous npm tarball (for comparison)', 'text', '', 'artifacts/package-previous.tgz');
    for (const input of [current.input, previous.input]) input.maxLength = 512;
    section.append(paragraph('Reads a .tgz or .tar.gz file in this project folder, up to 32 MiB, and lists its scripts and suspicious code. Nothing is installed or started, and the registry is not asked.'), current.label, previous.label,
      button('Inspect npm tarball', async () => { const request = {action:'inspect', path:current.input.value.trim()}; await requestDialog(() => api('/api/artifacts/npm', request), value => showNpmReport(value, request)); }, 'primary'),
      button('Compare npm tarballs', async () => { const request = {action:'compare', old_path:previous.input.value.trim(), new_path:current.input.value.trim()}; await requestDialog(() => api('/api/artifacts/npm', request), value => showNpmReport(value, request)); }));
    return section;
  }
  function showNpmReport(value, request) {
    const comparison = value.kind === 'npm_comparison';
    showDialog(comparison ? 'npm release comparison' : 'npm artifact inspection', value);
    operationContent.prepend(paragraph('This report describes captured archive bytes. A later change to either path requires another inspection. Absence of a finding does not prove package behavior or grant permission to install.', 'notice'));
    if (comparison) {
      operationContent.append(row('Previous archive SHA-256', value.old_artifact.sha256 || 'Unavailable', value.old_artifact.filename),
        row('Selected archive SHA-256', value.new_artifact.sha256 || 'Unavailable', value.new_artifact.filename),
        paragraph(`${value.total_deltas} observed changes · ${value.omitted_deltas} omitted from display · ${value.capability_comparison_available ? 'Capability observations comparable' : 'Capability comparison unavailable'}.`));
      for (const delta of value.deltas || []) operationContent.append(rawDetails(delta.kind, delta));
      for (const note of value.notes || []) operationContent.append(paragraph(typeof note === 'string' ? note : JSON.stringify(note), 'notice'));
    } else {
      for (const artifact of value.artifacts || []) {
        const detail = panel(artifact.artifact.filename); detail.append(badge(artifact.status), row('Archive SHA-256', artifact.artifact.sha256 || 'Unavailable', 'Captured bytes'),
          paragraph(`Archive: ${artifact.coverage.archive_complete ? 'fully read within supported format' : 'incomplete or refused'} · Metadata: ${artifact.coverage.metadata_complete ? 'inspected' : 'incomplete'} · Code: ${artifact.coverage.static_analysis_complete ? 'selected static checks complete' : 'partial'}.`));
        for (const signal of artifact.signals || []) detail.append(row(signal.kind, `${signal.member}: ${signal.evidence}`, signal.level));
        for (const issue of artifact.coverage.issues || []) detail.append(paragraph(`${issue.kind}: ${issue.detail}`, 'notice'));
        detail.append(paragraph(`${artifact.omitted_files} file details and ${artifact.omitted_signals} observations omitted from display.`, 'muted'));
        operationContent.append(detail);
      }
    }
    operationActions.append(button('Refresh and download npm report', async () => download('tirith-npm-report.json', await api('/api/artifacts/npm', request))));
  }
  function projectReviewPanel() {
    const section = panel('Review this project');
    const label = element('label', 'Project-relative files (optional)'); const paths = element('textarea'); paths.rows = 3; paths.maxLength = 8192; paths.setAttribute('aria-label', 'Project-relative files (optional)'); label.append(paths);
    section.append(paragraph('Reads the dependency lists, hooks, AI instructions and MCP settings of this project folder. It starts no package manager, hook or server. Leave the list empty to read all known files. It does not look into nested projects.'), label,
      button('Inspect selected project files', () => requestDialog(() => withRules(api('/api/project/review', {paths:paths.value.split('\n').map(path => path.trim()).filter(Boolean)})), showProjectReview), 'primary'));
    return section;
  }
  const fileStates = { inspected: 'Read', uninspected: 'Not read', unavailable: 'Cannot be read', unsupported: 'Not supported', changed_since_inspection: 'Changed since' };
  function showProjectReview(value) {
    showDialog('Project review', value);
    operationContent.prepend(paragraph(value.notice, 'notice'), paragraph(`${value.coverage.selected_files} selected files · ${value.coverage.inspected_bytes} inspected bytes · ${value.changed_files} identities changed since capture.`));
    if (value.presentation_incomplete) operationContent.append(paragraph('Some report details exceed the display limit. Select fewer files to inspect their evidence.', 'notice'));
    const noFolder = file => file.status === 'unavailable' && file.gaps?.length === 1 && file.gaps[0] === 'parent_absent_unreadable_or_linked';
    const paths = files => files.map(file => file.path).join(', '); const files = value.files || [];
    const missing = files.filter(file => file.status === 'absent'), folders = files.filter(noFolder);
    for (const file of files.filter(entry => !missing.includes(entry) && !folders.includes(entry))) {
      const item = panel(file.path); item.append(badge(lookup(fileStates, file.status, file.status), ['inspected', 'uninspected'].includes(file.status) ? '' : 'warning'));
      if (file.gaps?.length) item.append(paragraph(`Not complete: ${file.gaps.map(gap => gap.replace(/_/g, ' ')).join(', ')}.`, 'muted'));
      for (const finding of file.findings || []) { const text = paragraph(ruleName(finding.rule_id)); text.append(`: ${finding.description}`); item.append(text); }
      if (file.dependency_count) item.append(paragraph(`${file.dependencies?.length || 0} of ${amount(file.dependency_count, 'dependency', 'dependencies')} checked. The code of the packages was not read.`));
      operationContent.append(item);
    }
    if (missing.length) operationContent.append(paragraph(`Not in this project: ${paths(missing)}.`, 'muted'));
    if (folders.length) operationContent.append(paragraph(`The folder is not there, cannot be read or is a link: ${paths(folders)}.`, 'muted'));
    operationActions.append(button('Recheck retained file identities', () => requestDialog(() => api('/api/project/revalidate', {report_id:value.report_id}), showProjectReview)));
  }
  const availabilityNames = { available: 'All entries read', partial: 'Only a part was read', empty: 'No entries', absent: 'No log yet', unreadable: 'Cannot be read', disabled: 'Log is off', refresh_required: 'Refresh needed', corrupt: 'Damaged entries' };
  const actionNames = { allow: 'Allowed', warn: 'Warned', warnack: 'Asked first', block: 'Blocked' };
  function actionName(action) { return lookup(actionNames, String(action || '').toLowerCase().replace(/_/g, ''), action || 'Unknown'); }
  function localTime(value) { const time = new Date(value); return value && !Number.isNaN(time.getTime()) ? time.toLocaleString() : ''; }
  // The built-in title and advice of every rule, loaded once and only when a page shows rules.
  let ruleTexts = {}, ruleRequest = null;
  function loadRules() { if (!ruleRequest) ruleRequest = api('/api/rules', undefined, false).then(value => { ruleTexts = value.rules || {}; }).catch(() => { ruleRequest = null; }); return ruleRequest; }
  async function withRules(request) { const [value] = await Promise.all([request, loadRules()]); return value; }
  function ruleTitle(id) { return lookup(ruleTexts, id, undefined)?.title || id; }
  function ruleName(id) { const title = ruleTitle(id); const node = element('span', title); if (title !== id) node.append(' ', element('span', id, 'rule-id')); return node; }
  async function activity() {
    const wrapper = element('div'); const tools = element('form', undefined, 'toolbar');
    wrapper.append(await activitySummary());
    const action = select('Action', [['', 'All actions'], ['allow', 'Allowed'], ['warn', 'Warned'], ['warn_ack', 'Asked first'], ['block', 'Blocked']]);
    const rule = field('Rule ID', 'text', '', 'For example, curl_pipe_shell');
    const since = field('Since', 'datetime-local'); const result = element('div');
    tools.append(action.label, rule.label, since.label); const submit = element('button', 'Filter', 'primary'); submit.type = 'submit'; tools.append(submit); wrapper.append(tools, result);
    let cursor = null; let activeFilter = {}, rows = new Map(); let querySequence = 0;
    async function load(reset) {
      const query = ++querySequence;
      if (reset) { cursor = null; rows = new Map(); activeFilter = { action: action.input.value || null, rule: rule.input.value.trim() || null, since: since.input.value ? new Date(since.input.value).toISOString() : null, until: null }; }
      const data = await api('/api/history', { cursor, filter: activeFilter, limit: 100 });
      if (query !== querySequence) return;
      if (data.availability === 'refresh_required') { rows.clear(); cursor = null; result.replaceChildren(paragraph('The log changed while this page read it. Choose Filter to start again.', 'notice')); return; }
      const annotations = new Map((data.annotations?.entries || []).map(entry => [entry.event_id, entry]));
      for (const event of [...(data.events || [])].reverse()) { event.annotation = annotations.get(event.record?.event_id); rows.set(event.record_id, event); }
      while (rows.size > 1000) rows.delete([...rows.keys()].pop());
      cursor = data.next_cursor; result.replaceChildren();
      const recording = data.audit_recording; const recordingProblem = recording && (recording.log_obstacle || recording.state === 'failure_observed');
      if (recordingProblem) result.append(paragraph(recording.detail, 'notice'));
      const checks = [...rows.values()].filter(event => event.semantics === 'recorded_check').length;
      const list = panel('Entries, newest first'); const counts = new Map();
      list.append(paragraph(`Showing ${amount(checks, 'check', 'checks')} in ${amount(rows.size, 'entry', 'entries')}. A check does not show that the command ran afterwards.`, 'muted'));
      if (!rows.size) list.append(paragraph('No entries for this selection.', 'empty'));
      for (const event of rows.values()) {
        const record = event.record || event.event || event;
        if (event.semantics === 'recorded_check') for (const ruleId of new Set(record.rule_ids || [])) counts.set(ruleId, (counts.get(ruleId) || 0) + 1);
        const item = element('div', undefined, 'row entry'); const copy = element('div'); copy.append(element('strong', localTime(record.timestamp) || record.timestamp || 'No time recorded'), element('code', record.command_redacted || record.input || record.command || record.command_preview || 'Command text not kept'));
        for (const ruleId of new Set(record.rule_ids || [])) copy.append(element('small', ruleName(ruleId)));
        copy.append(rawDetails('All details of this entry', record));
        if (event.annotation?.availability === 'available') copy.append(paragraph(`Your label: ${event.annotation.expectation}. A label is only a note. It allows nothing.`, 'muted'));
        else if (event.annotation?.availability === 'unavailable') copy.append(paragraph('Your label could not be read, or it belongs to another entry.', 'muted'));
        item.append(copy, badge(actionName(record.action)));
        if (event.semantics === 'recorded_check' && /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(record.event_id || '')) item.append(button('Record expectation', () => {
          showDialog('Did you expect this command?', {detail:'Your answer is a note for later. It does not make an exception, and it does not allow future commands.'});
          const expectation = select('Was this operation intended?', [['expected','Yes, I expected it'],['unexpected','No, I did not expect it'],['unsure','I am not sure']]);
          if (event.annotation?.availability === 'available') expectation.input.value = event.annotation.expectation;
          operationContent.prepend(expectation.label);
          operationActions.append(button('Review expectation label', () => plan({kind:'feedback', change:{event_id:record.event_id, expectation:expectation.input.value}}), 'primary'));
        }));
        list.append(item);
      }
      result.append(list);
      const controls = element('div', undefined, 'actions'); controls.append(button('Refresh recent activity', () => load(true)));
      if (cursor && rows.size < 1000) controls.append(button('Show older entries', () => load(false)));
      result.append(controls);
      if (cursor && rows.size >= 1000) result.append(paragraph('This page shows at most 1,000 entries. Use a filter to see others.', 'muted'));
      if (counts.size) {
        const summary = panel('Rules in these entries');
        for (const [name, count] of [...counts].sort((a, b) => b[1] - a[1])) summary.append(ruleEntry(name, amount(count, 'time', 'times')));
        result.append(summary);
      }
      const coverage = element('details'); coverage.append(element('summary', 'How complete is this list?'),
        paragraph(lookup(availabilityNames, data.availability, data.availability)), paragraph(data.detail || (data.earlier_history_uninspected ? 'Older entries have not been read yet.' : 'The list holds the entries that this page has read.')),
        paragraph(`Damaged entries: ${data.malformed_lines || 0}. Entries that are too large: ${data.oversized_lines || 0}. The last entry is ${data.incomplete_tail ? 'not complete' : 'complete'}. `, 'muted'),
        paragraph(rich('This page does not check whether somebody changed the log. `tirith audit verify` does.'), 'muted'));
      if (recording && !recordingProblem) coverage.append(paragraph(recording.detail, 'muted'));
      if (recording) coverage.append(rawDetails('Details about writing the log', recording));
      result.append(coverage);
    }
    tools.addEventListener('submit', event => { event.preventDefault(); load(true).catch(showError); }); await load(true); return [wrapper];
  }
  // One rule: its title and how often, then its ID and what to do.
  function ruleEntry(id, often, more = []) {
    const entry = element('details'); const fix = lookup(ruleTexts, id, undefined)?.fix;
    entry.append(element('summary', `${ruleTitle(id)}: ${often}`), element('small', `Rule ID: ${id}`, 'rule-id'));
    if (fix) entry.append(paragraph(rich(`What you can do: ${fix}`)));
    entry.append(...more); return entry;
  }
  async function activitySummary() {
    const data = await withRules(api('/api/activity/summary')); const summary = panel('The last 7 days'); const counts = data.counts;
    if (data.availability === 'absent') summary.append(paragraph('Tirith has not saved a check yet. Checks appear here after you run commands in a terminal that uses Tirith.', 'empty'));
    else {
      summary.append(paragraph(`${amount(counts.recorded_checks, 'check', 'checks')}: ${counts.blocked_checks} blocked, ${counts.acknowledgement_required_checks} asked first, ${counts.warning_checks} warned, ${counts.allowed_checks} allowed.${counts.bypass_honored_checks ? ` ${amount(counts.bypass_honored_checks, 'check was', 'checks were')} skipped on request (TIRITH=0).` : ''}`));
      if (data.more_available) summary.append(paragraph('There is more to count. Choose Refresh to go on.', 'muted'));
      else if (data.earlier_history_uninspected) summary.append(paragraph('Older entries of the log were not counted.', 'muted'));
      if (['unreadable','disabled','refresh_required','corrupt'].includes(data.availability)) summary.append(paragraph(`${lookup(availabilityNames, data.availability, '')}. These numbers can be too low.`, 'notice'));
    }
    if (data.rules.length) summary.append(element('h3', 'Rules that stopped, asked or warned you most often'));
    for (const rule of data.rules.slice(0, 10)) {
      const examples = rule.examples.flatMap(example => [paragraph(`${localTime(example.timestamp)} · ${actionName(example.action)}`, 'muted'), element('code', example.command_preview)]);
      summary.append(ruleEntry(rule.rule_id, `${amount(rule.interruptions, 'time', 'times')}${rule.recorded_checks > rule.interruptions ? `, seen in ${amount(rule.recorded_checks, 'check', 'checks')}` : ''}`, examples));
    }
    summary.append(rawDetails('All numbers', data)); return summary;
  }
  const profileTexts = [['comfortable', 'Fewer warnings and questions. Dangerous commands are still blocked.'], ['balanced', 'Blocks dangerous commands, asks before a few risky ones and warns about others. A good choice for most people.'], ['strict', 'Asks before every command with a warning, and refuses when a check could not be completed.']];
  async function protection() {
    const effective = await api('/api/policy'); const inUse = profileInUse(effective); const managed = managingPolicy(effective);
    const intro = panel('How strict Tirith is');
    intro.append(paragraph(managed ? `${managed} decides this. Your own choice has no effect while it applies.` : inUse ? 'You can change to another profile at any time. You see every change first, and you can undo it.' : 'None of these profiles is in use. You see every change first, and you can undo it.'));
    const choices = element('div', undefined, 'grid');
    for (const [name, description] of profileTexts) {
      const choice = element('section', undefined, name === inUse ? 'profile in-use' : 'profile'); const marks = element('div', undefined, 'marks');
      if (name === inUse) marks.append(badge('In use', 'ok')); if (name === 'balanced') marks.append(badge('Recommended'));
      choice.append(element('h3', profileNames[name]), paragraph(description)); if (marks.childNodes.length) choice.append(marks);
      choice.append(button('Compare and review', () => previewProfile(name), name === 'balanced' && !inUse ? 'primary' : '')); choices.append(choice);
    }
    intro.append(choices);
    if (inUse && effective.resolution?.custom_profile_overrides?.length) intro.append(paragraph(`Your own settings stay on top of the profile: ${effective.resolution.custom_profile_overrides.join(', ')}.`, 'muted'));
    intro.append(button('Preview removing the profile', () => previewProfile('reset'), 'secondary'));
    const details = panel('All settings in effect'); details.append(paragraph('This is what Tirith uses now. A project or your organization can make it stricter than your own settings.'), rawDetails('Every value and where it comes from', effective));
    const tuning = panel('Too many questions?');
    tuning.append(paragraph('See which rules warned or stopped you most often before you change a setting. A warning that comes often is not proof that you can turn it off.'),
      button('Review recent warnings', () => requestDialog(() => withRules(api('/api/policy/tuning')), value => {
        showDialog('Recent warnings', value);
        const often = (value.rule_stats || []).filter(rule => rule.blocked || rule.warned).slice(0, 10);
        operationContent.prepend(paragraph(`${amount(value.records_analyzed, 'check', 'checks')} read.${value.coverage.earlier_history_uninspected ? ' Older entries were not read.' : ''}`),
          ...often.map(rule => row(ruleName(rule.rule_id), `${rule.blocked} blocked, ${rule.warned} warned or asked`)),
          paragraph('These numbers do not show that a warning was wrong, or that a command is safe.', 'notice'),
          paragraph(rich('`tirith policy simulate` shows what a change would do to one command. An exception for one target is safer than turning a rule down. A file in a project cannot turn a rule down.')));
      })));
    return [intro, skillInstalls(effective), packageLookups(effective), productionAccounts(), tuning, rolloutPanel(), advancedSettings(effective), details];
  }
  // A change of one personal setting: preview first, then the reviewed plan.
  function reviewSetting(change, heading) { return requestDialog(() => api('/api/settings/preview', change), preview => { showDialog(heading, preview); personalPlanButton(preview, () => plan({kind:'personal_setting', change})); }); }
  function skillInstalls(effective) {
    const section = panel('Agent skill installs'); const control = effective.personal_controls?.block_skill_installs;
    const known = typeof control?.effective_value === 'boolean'; const blocked = control?.effective_value === true;
    const action = button(blocked ? 'Allow checked skill installs' : 'Block every skill install', () => reviewSetting({setting:'block_skill_installs', value:!blocked}, 'Review skill installs'), 'primary');
    action.disabled = !known || control.personal_authority?.state === 'overridden';
    section.append(badge(!known ? 'State unavailable' : blocked ? 'Every install blocked' : 'Checked before install', blocked ? 'warning' : ''),
      paragraph('Skills are instructions and scripts that your coding agent follows. Tirith reads a skill before it is installed and blocks the ones that it recognizes as malicious. When it cannot read all of a skill, it asks you in the terminal. A coding agent is refused; you can run the command yourself if you trust the source.'),
      paragraph('A skill without a finding can still be unsafe. If you want no new skills, block every skill install and update. This is off unless you turn it on.', 'muted'));
    if (control?.personal_authority?.state === 'overridden') section.append(paragraph(`Managed by ${policySource(control.personal_authority.governing_source)}. Contact its owner to change this.`, 'notice'));
    section.append(action, commandRow('See it work', 'This harmless command must be reported as blocked. It installs nothing.', 'tirith check -- npx skills add https://malicious-skill-test.invalid'));
    return section;
  }
  function packageLookups(effective) {
    const section = panel('Package lookups');
    section.append(paragraph('Before an install command runs, Tirith asks public services about the package. It sends the package name and version, never your files. When an answer takes too long, you get a warning; Tirith finishes the lookup in the background, and the next check uses the answer.'));
    for (const [setting, title, detail, name] of [['osv_enabled', 'OSV', 'Knows the security problems of each version.', 'the OSV lookup'], ['deps_dev_enabled', 'deps.dev and ecosyste.ms', 'Know the age and the maintainers of a package.', 'the deps.dev lookup']]) {
      const control = effective.personal_controls?.[`threat_intel.${setting}`]; const value = control?.effective_value; const on = value === true;
      const action = button(`Turn ${on ? 'off' : 'on'} ${name}`, () => reviewSetting({setting, value:!on}, 'Review package lookups'));
      action.disabled = typeof value !== 'boolean' || control.personal_authority?.state === 'overridden';
      section.append(row(title, detail, typeof value !== 'boolean' ? 'State unavailable' : on ? badge('On', 'ok') : badge('Off'), [action]));
    }
    section.append(paragraph(rich('Turn both off if no package name may leave this computer. The signed threat database on this computer still works, and commands that you start with `--online` still ask the package registry. If you turn off only deps.dev, an install without an exact version always shows a warning.'), 'muted'));
    const internal = effective.policy?.package_policy?.internal_package_names; const names = Array.isArray(internal) ? internal.length : 0;
    section.append(row('Names of your own packages', rich('Tirith can report a public package that uses the name of a package of your company. List your names under `internal_package_names` in a policy file. `tirith install --online` and `tirith ecosystem scan --online` use the list.'), names ? amount(names, 'name', 'names') : 'No names yet'));
    return section;
  }
  function productionAccounts() {
    const section = panel('Label your production accounts');
    section.append(paragraph('Tirith then stops commands that could delete something there. Without a label it cannot know which cloud account or cluster is production. For Terraform and Pulumi it knows only the account that is active in your terminal, not one that the command itself chooses.'),
      commandRow('Add a label', rich('`aws:prod` is an example. `tirith context status` shows the names of your accounts.'), 'tirith context label aws:prod production --scope user'));
    return section;
  }
  function rolloutPanel() {
    const section = panel('Try a profile on your own commands'); const form = element('form');
    const profile = select('Candidate profile', [['comfortable','Comfortable'],['balanced','Balanced'],['strict','Strict']]); profile.input.value = 'balanced';
    const scope = select('Policy authority', [['user','My own policy'],['org','The policy of my organization (only the owner of its file)']]);
    const shell = select('Workflow shell', [['posix','Bash / Zsh / POSIX'],['fish','Fish'],['powershell','PowerShell']]);
    const commandsLabel = element('label','Representative commands, one per line'); const commands = element('textarea'); commands.rows = 5; commands.required = true; commands.maxLength = 12000; commandsLabel.append(commands);
    const interactive = field('I type these commands myself, so Tirith can ask me', 'checkbox'); interactive.input.checked = true;
    const submit = element('button','Prepare impact review','primary'); submit.type='submit';
    form.append(profile.label, scope.label, shell.label, commandsLabel, interactive.label, submit);
    form.addEventListener('submit', event => { event.preventDefault(); plan({kind:'policy_rollout', change:{profile:profile.input.value, scope:scope.input.value, commands:commands.value.split('\n').filter(value => value.trim()), shell:shell.input.value, interactive:interactive.input.checked}}).catch(showError); });
    section.append(paragraph('Tirith compares its decision for each command before and after the change. It runs none of the commands. You decide afterwards whether to apply the profile.'), form); return section;
  }
  // The same names, order and sentences as the table in docs/profiles-and-settings.md.
  const settingTexts = [
    ['strict_warn', 'Ask before a command with a warning runs', 'Off by default: the warning is only shown.'],
    ['allow_bypass_env', 'Let me skip a check with TIRITH=0', 'Lets `TIRITH=0 COMMAND` skip the check in your terminal. On by default.'],
    ['allow_bypass_env_noninteractive', 'Let scripts and agents skip a check with TIRITH=0', 'Off by default.'],
    ['fail_mode', 'When Tirith itself fails', '"Run the command" is the default. "Block the command" is safer, but an error in Tirith can then stop your work.'],
    ['paranoia', 'How much is reported', '1 (default) and 2 report Medium and above, 3 adds Low, 4 adds Info.'],
    ['rule_severity', 'The severity of one rule', 'High and Critical block, Medium warns. Activity shows the ID of each rule.'],
    ['block_skill_installs', 'Block every agent skill install', 'Refuses every agent-skill install and update. Off by default: a skill is checked before its install.'],
    ['osv_enabled', 'Look up known vulnerabilities online (OSV)', 'Asks OSV about known vulnerabilities before a package is installed. It gets the package name and version. On by default.'],
    ['deps_dev_enabled', 'Look up package age and maintainers online (deps.dev, ecosyste.ms)', 'They get the package name and version. On by default. If you turn off only this one, an install without an exact version always shows a warning.'],
    ['auto_update_hours', 'Refresh the threat database every', 'Every 24 hours by default. Off means that Tirith learns about new malicious packages and sites only when you run `tirith threat-db update`.'],
    ['iac_require_plan_before_apply', 'Require a saved plan before terraform or pulumi apply', 'Blocks `terraform apply`, `tofu apply` and `pulumi up` without a saved plan that `tirith iac check-plan` has recorded. Off by default.'],
    ['context_guard_enabled', 'Stop deletions in production accounts', 'Stops commands that could delete something in a cloud account or cluster that you labeled as production. On by default, but it needs your labels.'],
    ['env_guard_enabled', 'Guard the secrets in your environment', 'Blocks a download that is piped into a shell while secrets such as API keys are set, and warns when the environment is sent over the network. Off by default.'],
    ['exec_guard_enabled', 'Warn about programs in /tmp or in the project', 'It also blocks one when its folder is writable and stands before the system folders in `PATH`. Off by default.'],
    ['hooks_guard_enabled', 'Check repository hooks before they start', 'Checks the hooks and scripts of a repository before a command that starts them. Off by default.'],
    ['scan_require_complete', 'Let a scan fail when it could not read everything', '`tirith scan --ci` then fails when it could not read a file that matters. Off by default.'],
    ['audit_flush_to_disk', 'Wait until each log entry is on the drive (slower on macOS)', 'macOS: waits until the drive has stored each log entry before a command runs. Other systems always wait. Off by default.'],
    ['baseline_enabled', 'Note when a finding is new for you', 'Keeps a history on this computer, without host or folder names. It never changes a decision. Off by default.'],
    ['mcp_redact_injection', 'Remove a prompt injection from an MCP answer', 'When an answer is blocked only because of a prompt injection, Tirith removes that text and passes on the rest with a warning. Off by default.']
  ];
  const settingPaths = { scan_require_complete: 'scan.require_complete', osv_enabled: 'threat_intel.osv_enabled', deps_dev_enabled: 'threat_intel.deps_dev_enabled', auto_update_hours: 'threat_intel.auto_update_hours' };
  const settingValues = {
    fail_mode: [['open', 'Run the command'], ['closed', 'Block the command']], paranoia: [1, 2, 3, 4].map(level => [level, String(level)]), rule_severity: [['LOW', 'Low'], ['MEDIUM', 'Medium'], ['HIGH', 'High'], ['CRITICAL', 'Critical']],
    auto_update_hours: [[0, 'Off'], [6, '6 hours'], [24, '24 hours (default)'], [72, '3 days (72 hours)'], [168, '7 days (168 hours)']]
  };
  function advancedSettings(effective) {
    const section = panel('Advanced settings'); const form = element('form');
    if (effective.personal_controls_omitted) section.append(paragraph('Field summaries are unavailable because this policy response is large. The full policy at the end of this page still shows every value, and the profile previews still work.', 'notice'));
    const setting = select('Setting', settingTexts.map(([name, title]) => [name, title])); setting.input.id = 'advanced-setting';
    const value = select('Personal value', []); const rule = field('Rule to customize', 'text', '', 'Exact rule ID'); const current = element('div'); const help = paragraph('', 'muted');
    help.id = 'advanced-setting-help'; setting.input.setAttribute('aria-describedby', help.id);
    rule.input.maxLength = 128; let options = [];
    const submit = element('button','Compare personal change','primary'); submit.type='submit';
    function showControl() {
      const selected = setting.input.value;
      const canonical = selected === 'rule_severity' ? `severity_overrides.${rule.input.value.trim()}` : lookup(settingPaths, selected, selected);
      const control = effective.personal_controls?.[canonical];
      current.replaceChildren(selected === 'rule_severity' && !control ? paragraph('Enter the ID of the rule first.', 'muted') : policyFieldControl(control));
      const overridden = control?.personal_authority?.state === 'overridden';
      value.input.disabled = !control || overridden; submit.disabled = !control || overridden;
    }
    function choices() {
      const selected = setting.input.value; value.input.replaceChildren(); help.replaceChildren(rich(settingTexts.find(([name]) => name === selected)[2]));
      // The change is sent as JSON, so each choice keeps its type: a number stays a number.
      options = [[null, 'Remove my value'], ...lookup(settingValues, selected, [[true, 'On'], [false, 'Off']])];
      options.forEach(([key, title]) => { const option = element('option', title); option.value = key === null ? 'reset' : String(key); value.input.append(option); });
      rule.label.hidden = selected !== 'rule_severity'; rule.input.required = !rule.label.hidden;
      showControl();
    }
    setting.input.addEventListener('change', choices); choices();
    rule.input.addEventListener('input', showControl);
    form.append(setting.label, help, value.label, rule.label, current, submit);
    form.addEventListener('submit', event => { event.preventDefault();
      const change = {setting:setting.input.value, value:options[value.input.selectedIndex][0]};
      if (setting.input.value === 'rule_severity') change.rule = rule.input.value.trim();
      reviewSetting(change, 'Review personal setting').catch(showError);
    });
    section.append(paragraph('These settings change your own policy. They stay when you change the profile. "Remove my value" goes back to the value from the profile or the default.'), form); return section;
  }
  async function previewProfile(profile) {
    return requestDialog(() => api('/api/profile/preview', {profile}), value => {
      showDialog('Review personal profile', value);
      personalPlanButton(value, () => plan({kind:'profile', profile}));
    });
  }
  function policyValue(value) { return value === undefined ? 'Unavailable' : value === null ? 'Not set' : typeof value === 'boolean' ? (value ? 'On' : 'Off') : typeof value === 'string' ? value : JSON.stringify(value); }
  function policySource(source) {
    const names = {default:'Built-in defaults', user:'Personal policy', org:'Organization policy', repo:'Repository policy', remote:'Remote policy', remote_cache:'Cached remote policy', incident:'Incident policy', not_set:'Not set in any policy'};
    const name = names[source?.kind] || (source?.kind && source.kind !== 'unknown' ? String(source.kind).replace(/[_-]/g, ' ') : 'Source not known');
    return source?.path ? `${name}: ${source.path}` : name;
  }
  function policyFieldControl(control) {
    const node = element('div', undefined, 'policy-field-control');
    if (!control) { node.append(paragraph('Tirith cannot tell who decides this setting, so you cannot change it here.', 'notice')); return node; }
    node.append(row('Value in effect now', policySource(control.effective_source), control.effective_value_omitted ? 'Value too large to display here' : policyValue(control.effective_value)));
    if (control.effective_value_omitted) node.append(paragraph('The full policy at the end of the Protection page shows the whole value.', 'muted'));
    const authority = control.personal_authority;
    if (authority?.state === 'overridden') {
      node.append(paragraph(`Managed by ${policySource(authority.governing_source)}. Your own change would have no effect. Contact the owner of that policy.`, 'notice'));
    } else if (authority?.state === 'effective') {
      node.append(paragraph('You can change this setting. A project or your organization can still make it stricter.', 'muted'));
    } else {
      node.append(paragraph('Tirith cannot tell whether your own change would have an effect. It checks again before it applies the change.', 'notice'));
    }
    if (authority?.reason && authority.state !== 'effective') node.append(paragraph(authority.reason, 'muted'));
    if (control.contributions?.length) {
      const details = element('details'); details.append(element('summary', 'Where this value comes from'));
      for (const contribution of control.contributions.slice(0, 8)) details.append(paragraph(`${policySource(contribution.source)}: ${contribution.reason}`));
      details.append(paragraph('The list also names policies that did not change the value.', 'muted'));
      node.append(details);
    }
    if (control.contributions?.length > 8 || control.contributions_omitted) node.append(paragraph('More sources are not shown here.', 'muted'));
    if (control.neutralized_settings?.length) node.append(paragraph('The project asked for a weaker value. Tirith ignored it.', 'muted'));
    if (control.neutralized_settings_omitted) node.append(paragraph('More ignored values of the project are not shown here.', 'muted'));
    if (control.source_paths_omitted) node.append(paragraph('Some file paths are not shown here.', 'muted'));
    return node;
  }
  function personalPlanButton(preview, create) {
    const controls = preview.control ? [preview.control] : (preview.field_changes || []).map(change => change.control);
    const overridden = controls.some(control => control?.personal_authority?.state === 'overridden');
    const action = button('Create change plan', create, 'primary'); action.disabled = overridden;
    operationActions.append(action);
    if (overridden) operationContent.append(paragraph('Another policy decides this, so your own change would have no effect.', 'notice'));
  }
  function field(title, type = 'text', value = '', placeholder = '') { const label = element('label', title); const input = element('input'); input.type = type; input.value = value; input.placeholder = placeholder; if (type === 'checkbox') label.replaceChildren(input, document.createTextNode(title)); else label.append(input); return { label, input }; }
  function select(title, options) { const label = element('label', title); const input = element('select'); input.setAttribute('aria-label', title); for (const [value, text] of options) { const option = element('option', text); option.value = value; input.append(option); } label.append(input); return { label, input }; }
  function exceptionExpiryLabel(grant) {
    if (grant.state_reason === 'invalid_expiry' || (grant.permanent === false && !grant.expires_at)) return 'The end date is not valid, so it has no effect';
    if (grant.expires_at) return `Until ${localTime(grant.expires_at) || grant.expires_at}`;
    return grant.state === 'invalid' ? 'No valid end date, so it has no effect' : 'Without an end date';
  }
  const grantStates = { effective: 'In effect', recorded: 'Not used here', overridden: 'Overruled', expired: 'Expired', revoked: 'Revoked', invalid: 'Not valid' };
  const grantReasons = { deadline_reached: '', operator_revoked: '', invalid_expiry: '', eligible_exception_other_blockers_may_remain: '', different_or_unavailable_project: 'It belongs to another project.',
    target_matches_blocklist: 'The target is on a blocklist, and that is stronger.', repository_content_cannot_authorize_trust: 'A file in a project cannot allow anything for you.', invalid_pattern_or_rule: 'The target or the rule is not valid.', wildcard_never_matches: 'A wildcard at this place never matches.' };
  async function exceptions() {
    const data = await withRules(api('/api/exceptions')); const wrapper = element('div'); const list = panel('Your exceptions');
    const search = field('Search exceptions', 'search'); list.append(search.label); const rows = element('div'); list.append(rows);
    function render() {
      rows.replaceChildren(); const grants = (data.grants || []).filter(grant => JSON.stringify(grant).toLowerCase().includes(search.input.value.toLowerCase()));
      if (!grants.length) rows.append(paragraph(search.input.value ? 'No exception matches this search.' : 'No exceptions. Every rule applies to every command.', 'empty'));
      for (const grant of grants) {
        const node = element('div', undefined, 'row entry'); const copy = element('div'); copy.append(element('strong', grant.pattern || 'Cannot be used'), element('small', `${lookup({ user: 'Your account', project: 'This project', repo: 'A file in this project' }, grant.scope, 'Unknown scope')} · ${exceptionExpiryLabel(grant)}`), element('small', grant.rule_id ? ruleName(grant.rule_id) : 'All rules'));
        const why = lookup(grantReasons, grant.state_reason, String(grant.state_reason || '').replace(/_/g, ' '));
        for (const text of [why, grant.remedy]) if (text) copy.append(element('small', rich(text)));
        copy.append(rawDetails('All details of this exception', grant));
        const actions = element('div', undefined, 'actions');
        if (grant.id) { actions.append(button('Revoke', () => plan({ kind: 'trust_revoke', grant_id: grant.id })), button('Change expiry', () => expiryDialog(grant))); }
        if (grant.id && ['user', 'project'].includes(grant.scope)) actions.append(button('Explain trust eligibility', () => requestDialog(() => api('/api/exceptions/explain', {target:grant.id, scope:grant.scope}), value => showDialog('Permission explanation', value))));
        copy.append(actions); node.append(copy, badge(lookup(grantStates, grant.state, grant.state || 'Unknown'), grant.state === 'effective' ? 'ok' : grant.state === 'invalid' ? 'warning' : '')); rows.append(node);
      }
    }
    search.input.addEventListener('input', render); render();
    const add = panel('Add an exception'); const form = element('form'); const pattern = field('Exact target', 'text', '', 'https://example.org/install.sh'); pattern.input.required = true;
    const rule = field('Rule ID', 'text', '', 'Exact rule ID'); rule.input.required = true;
    const broad = field('Allow a domain or wildcard target', 'checkbox');
    const allRules = field('Apply to all eligible rules', 'checkbox');
    const permanent = field('Keep this exception without an expiry', 'checkbox');
    allRules.input.addEventListener('change', () => { rule.input.required = !allRules.input.checked; rule.input.disabled = allRules.input.checked; });
    const scope = select('Scope', [['project', 'This project'], ['user', 'Your account']]); const ttl = field('Expiry', 'text', '7d', 'For example, 7d');
    const reason = field('Reason', 'text'); const submit = element('button', 'Review exception', 'primary'); submit.type = 'submit';
    permanent.input.addEventListener('change', () => { ttl.input.disabled = permanent.input.checked; });
    form.append(pattern.label, rule.label, scope.label, ttl.label, reason.label, broad.label, allRules.label, permanent.label, paragraph('An exception is valid for one exact target, one rule and a limited time unless you choose more. Rules that never allow exceptions and the restrictions of a project stay.', 'muted'), submit);
    form.addEventListener('submit', event => { event.preventDefault(); plan({ kind: 'trust_add', pattern: pattern.input.value.trim(), rule: allRules.input.checked ? null : rule.input.value.trim(), scope: scope.input.value, ttl: permanent.input.checked ? null : ttl.input.value.trim(), broad: broad.input.checked, all_rules: allRules.input.checked, permanent: permanent.input.checked, reason: reason.input.value.trim() || null }).catch(showError); });
    add.append(form); wrapper.append(list, add); return [wrapper];
  }
  function expiryDialog(grant) { showDialog('Change exception expiry', { grant_id: grant.id, target: grant.pattern, current_expiry: grant.expires_at }); const ttl = field('New expiry', 'text', '7d'); operationContent.append(ttl.label); operationActions.append(button('Review expiry change', () => plan({ kind: 'trust_expiry', grant_id: grant.id, ttl: ttl.input.value.trim() }), 'primary')); }
  function shellsPanel(state) {
    const section = panel('Your terminals'); const { current = 0, stale = 0, more_possible: more = false } = state.terminals || {}; const shells = shellsOf(state);
    if (!shells.length) section.append(paragraph('Tirith found no shell that it can set up.', 'empty'));
    for (const shell of shells) {
      const name = `${shell.name}${shell.shell === 'nushell' ? ' (warns only, cannot block)' : ''}`;
      const limit = shell.state === 'broken' || (shell.shell === 'nushell' && !shell.note) ? '' : shellLimit(shell);
      const facts = [shell.usual ? 'Your usual shell.' : '', shell.state === 'set_up' ? 'Its start-up file starts Tirith.' : shell.state === 'broken' ? `Tirith is not active here. ${brokenReason(shell)}` : 'Its start-up file does not start Tirith.', limit];
      const status = shell.state === 'set_up' ? badge('Set up', 'ok') : badge(shell.state === 'broken' ? 'Needs a repair' : 'Not set up', shell.state === 'broken' || shell.usual ? 'warning' : '');
      const detail = rich(facts.filter(Boolean).join(' '));
      section.append(shell.command ? commandRow(name, detail, shell.command, status) : row(name, detail, status));
      if (shell.shell === 'powershell' && shell.state !== 'not_set_up') section.append(scriptsDisabled());
    }
    const open = cannotCount(state) ? 'This page cannot count the terminals that use Tirith here.'
      : `${current ? `${more ? 'At least ' : ''}${amount(current, 'open terminal has', 'open terminals have')} loaded the current hook.` : 'No open terminal has loaded the current hook.'}${stale ? ` ${amount(stale, 'open terminal still uses', 'open terminals still use')} an older hook: close ${stale === 1 ? 'it' : 'them'} and open a new one.` : ''}`;
    section.append(paragraph(`${open} A terminal uses the hook only if you opened it after the setup.`, 'muted'));
    return section;
  }
  function agentsPanel(agents) {
    const section = panel('Coding agents');
    section.append(paragraph('Tirith can check the commands that a coding agent runs. Each agent needs its own hook, and an upgrade of Tirith does not renew these hooks. After you run a command from this list, restart the agent.'));
    if (!agents.length) section.append(paragraph('Tirith found no coding agent on this computer or in this project.', 'empty'));
    for (const agent of agents) {
      const facts = [agent.scope === 'project' ? 'This project.' : 'Your account.', agent.note || (agent.state === 'outdated' ? 'Its hook is from an older Tirith or is damaged, or the settings of the agent do not start it.' : ''), agent.reach === 'on_request' ? 'Tirith\'s tools only; no hook for every command.' : agent.state === 'not_set_up' ? 'Tirith does not check its commands.' : '', agent.needs_project ? 'Run the command in the folder of a project.' : ''];
      const status = agent.state === 'set_up' ? badge('Up to date', 'ok') : badge(agent.state === 'outdated' ? 'Needs an update' : 'Not set up', 'warning');
      const detail = facts.filter(Boolean).join(' ');
      section.append(agent.command ? commandRow(agent.name, detail, agent.command, status) : row(agent.name, detail, status));
    }
    section.append(paragraph('An up-to-date hook does not prove that the agent loads it. The list covers your account and the folder in which the dashboard was started.', 'muted'));
    return section;
  }
  async function integrations() {
    const [state, lifecycle] = await Promise.all([api('/api/integrations'), api('/api/lifecycle')]); const shells = shellsOf(state);
    const setup = panel('Change one shell'); const shell = select('Intended shell', [['', 'Choose a shell'], ['bash', 'Bash'], ['zsh', 'Zsh'], ['fish', 'Fish'], ['nushell', 'Nushell (warns only, cannot block)'], ['powershell', 'Windows PowerShell 5.1'], ['pwsh', 'PowerShell 7']]);
    const choose = () => { if (!shell.input.value) throw new Error('Choose the shell whose start-up file you want to change.'); return shell.input.value; };
    setup.append(paragraph('Set up, repair or remove Tirith in the start-up files of one shell. You see every file before anything changes. Open a new terminal afterwards.'), shell.label,
      button('Review setup', () => plan({ kind: 'shell', change: { action: 'install', shell: choose(), force: false } }), 'primary'),
      button('Review repair', () => plan({ kind: 'shell', change: { action: 'install', shell: choose(), force: true } })),
      button('Review removal', () => plan({ kind: 'shell', change: { action: 'remove', shell: choose() } })),
      button('Show the start-up files', () => requestDialog(() => api('/api/integrations/inspect', {shell:choose()}), value => showDialog('Start-up files', value))));
    const verify = panel('Test that Tirith blocks');
    verify.append(paragraph('Open a new Bash, Zsh or Fish terminal and run the first command there. It explains the test. Run each of its steps separately, in the same terminal. The result counts for that terminal only, and this page cannot see it. PowerShell and Nushell have no such test.'),
      commandRow('Show the steps', 'Changes nothing.', 'tirith doctor --verify-shell'), commandRow('Start the test', 'Prints three harmless commands to run one after the other.', '_tirith_verification_probe start'), rawDetails('All details about your terminals', { state, loaded: lifecycle.loaded_integration }));
    const recommended = panel('Set up in one step');
    const usual = shells.find(entry => entry.usual && plannedShells.includes(entry.shell));
    const recommendedShell = select('Personal setup shell', [['', 'Choose your shell'], ['bash','Bash'], ['zsh','Zsh'], ['fish','Fish']]); if (usual) recommendedShell.input.value = usual.shell;
    const recommendedProfile = select('Personal setup profile', [['balanced','Balanced (recommended)'], ['comfortable','Comfortable'], ['strict','Strict']]);
    const recommendedClaude = field('Include Claude Code', 'checkbox');
    recommended.append(paragraph('One review for your shell, the profile that decides how strict Tirith is, and Claude Code if you want it. Settings that you wrote yourself stay. Open a new terminal afterwards.'), recommendedShell.label, recommendedProfile.label, recommendedClaude.label,
      paragraph('Claude Code loads the hook after a restart.', 'muted'),
      button('Review personal setup', () => {
        if (!recommendedShell.input.value) throw new Error('Choose the shell whose start-up file you want to change.');
        return plan({kind:'recommended_setup', change:{shell:recommendedShell.input.value, profile:recommendedProfile.input.value, claude_code:recommendedClaude.input.checked}});
      }, 'primary'));
    return [shellsPanel(state), agentsPanel(state.agents || []), recommended, setup, verify];
  }
  const installNames = { 'self-managed': 'The install script or a downloaded file', homebrew: 'Homebrew', cargo: 'Cargo', npm: 'npm', scoop: 'Scoop', chocolatey: 'Chocolatey', nix: 'Nix', mise: 'mise', asdf: 'asdf', aur: 'AUR (pacman)', apt: 'A .deb package', dnf: 'An .rpm package', hermes: 'Hermes' };
  // For these the guidance is one command to copy. For the others it is a sentence.
  const commandInstalls = ['homebrew', 'cargo', 'npm', 'scoop', 'chocolatey', 'mise'];
  function versionPanel(lifecycle) {
    const install = panel('Version and updates'); const channel = lookup(installNames, lifecycle.install_method, '');
    install.append(row('Tirith version', `${lifecycle.installed_binary.version || 'Unknown'}. Installed with: ${channel || 'not recognized'}.`));
    if (lifecycle.multiple_binaries) install.append(paragraph(rich('There is more than one Tirith program on this computer. After an upgrade your terminal can still use the old one. `tirith doctor` lists them.'), 'notice'));
    if (lifecycle.self_replaceable) install.append(commandRow('Is there a newer version?', 'This page does not look for one. This command does, and changes nothing.', 'tirith update --dry-run'),
      commandRow('Upgrade', 'Checks the signature of the new release before it replaces the program.', 'tirith update'),
      commandRow('Go back', 'Brings back the program that the last update replaced. Going back to 0.5.1 or older is not possible.', 'tirith update --rollback'));
    else if (lifecycle.upgrade_guidance && commandInstalls.includes(lifecycle.install_method)) install.append(commandRow('Upgrade', `This page does not look for a newer version. ${channel} does, and installs it.`, lifecycle.upgrade_guidance));
    else if (lifecycle.upgrade_guidance) install.append(row('Upgrade', `This page does not look for a newer version. To get one: ${lifecycle.upgrade_guidance}.`));
    else install.append(commandRow('Upgrade', 'Tirith does not recognize how it was installed. This command shows where the program is. Then upgrade it in the way you installed it.', 'tirith version --provenance'));
    install.append(paragraph('Upgrades run in a terminal. This page never replaces the program.', 'muted'), rawDetails('All details about this installation', lifecycle));
    return install;
  }
  function afterUpgradePanel(state) {
    const section = panel('After an upgrade'); const stale = state.terminals?.stale || 0; const outdated = (state.agents || []).filter(agent => agent.state === 'outdated');
    section.append(paragraph('An upgrade does not do these steps for you.'));
    if (state.outdated_daemon) section.append(paragraph(`The Tirith daemon is still ${state.outdated_daemon}. Tirith does not use its answers, so checks are slower. Restart it with the command in the last step.`, 'notice'));
    const steps = [
      row('Open a new terminal', `Terminals that are already open keep the old hook.${stale ? ` ${amount(stale, 'open terminal uses', 'open terminals use')} an older hook now.` : ''}`, stale ? badge('To do', 'warning') : ''),
      commandRow('Update the hooks of your coding agents', rich(`\`tirith doctor\` names each agent whose hook needs an update, with the command to run. Then restart that agent.${outdated.length ? ` Now: ${listed(outdated.map(agent => agent.name))}.` : ''}`), 'tirith doctor', outdated.length ? badge('To do', 'warning') : '')];
    if (!onWindows(state)) steps.push(commandRow('Restart the daemon, if you use it', 'Stops the old one and starts the new one.', 'tirith daemon stop && tirith daemon start --detach', state.outdated_daemon ? badge('To do', 'warning') : ''));
    for (const shell of shellsOf(state).filter(entry => entry.state === 'broken')) {
      const parts = [`Repair ${shell.name}`, rich(brokenReason(shell))]; const status = badge('To do', 'warning');
      steps.unshift(shell.command ? commandRow(...parts, shell.command, status) : row(...parts, status));
    }
    section.append(stepList(steps.map(body => ({ body })))); return section;
  }
  async function settings() {
    const [lifecycle, fresh, jobs, state] = await Promise.all([api('/api/lifecycle'), api('/api/freshness'), api('/api/jobs'), api('/api/state')]);
    const sources = panel('Threat database'); sources.append(paragraph('The list of known malicious packages, sites and addresses. It is signed, and Tirith checks the signature.'), threatDbFreshness(fresh));
    const local = panel('Close the dashboard'); local.append(paragraph('Stops this local page after running changes have finished. It changes nothing in your terminals or agents. It also stops by itself after 30 minutes without use.'), button('Close local service', () => requestDialog(() => api('/api/quiesce', {}), response => { showDialog('The dashboard is closing', response); document.querySelector('#session-state').textContent = 'Closing. Run tirith dashboard to open it again.'; }), 'secondary'));
    const exportPanel = panel('Save this status as a file'); exportPanel.append(paragraph('A JSON file with the version and threat database details of this page. Secrets that Tirith recognizes are removed. Nothing is sent anywhere.'), button('Download JSON', async () => { const [currentLifecycle, freshness] = await Promise.all([api('/api/lifecycle'), api('/api/freshness')]); download('tirith-local-status.json', {lifecycle:currentLifecycle, freshness}); }));
    const retention = panel('Move or delete old log entries'); retention.append(paragraph('Moves the current log into a private archive and starts a new one. The old entries stay as they are. You can undo this as long as no new entry was written.'), button('Review audit rotation', () => plan({kind:'audit_retention'})));
    const segment = field('Retained segment ID', 'text', '', 'The operation ID of the finished move');
    const erase = field('I understand that deleting this segment permanently removes its retained records', 'checkbox');
    retention.append(segment.label, paragraph('An export copies one archive to a private folder on this computer. It holds the entries as they are, so do not share it as a support report. After a deletion only a record of the deletion stays. You cannot undo a deletion.'),
      button('Review segment export', () => plan({kind:'audit_segment', change:{action:'export', segment_id:segment.input.value.trim()}})), erase.label,
      button('Review permanent segment deletion', () => {
        if (!erase.input.checked) throw new Error('Confirm first that the entries cannot be restored.');
        return plan({kind:'audit_segment', change:{action:'delete', segment_id:segment.input.value.trim(), acknowledge_irreversible:true}});
      }));
    const recent = panel('Saved changes and recovery'); recent.append(paragraph('Every change that you made here is saved. Open one to see its result or to undo it. A change goes on when you close the page.'));
    if (!jobs.operations.length) recent.append(paragraph('No changes yet.', 'empty'));
    for (const operation of jobs.operations) recent.append(row(lookup(operationNames, operation.kind, operation.kind || 'Saved change'), `${localTime(operation.created_at * 1000)} · Operation ID ${operation.operation_id}`, operation.no_op ? 'unchanged' : shownState(operation), [button('Open saved operation', () => requestDialog(() => api('/api/operations', {operation_id:operation.operation_id, action:'status'}), stored => { showDialog('Saved operation', stored); displayOperation(stored); }))]));
    recent.append(rawDetails('How many changes were read', jobs.coverage));
    const team = element('details', undefined, 'group'); const teamPanels = [await teamConnectionPanel(), await teamEnrollmentPanel(), teamRolloutPanel()];
    team.append(element('summary', 'Team policy (optional, for a policy server)'), ...teamPanels); team.open = teamPanels.some(section => section.dataset.used === 'true');
    const approval = element('details', undefined, 'group'); const approvalPanel = panel('Administrator approval'); approval.append(element('summary', 'Administrator approval (not used in this version)'), approvalPanel);
    approvalPanel.append(row('Package approval', state.package_approval.detail), paragraph(state.package_approval.next_action), paragraph('Checks of your commands do not need sudo. This page never asks for an administrator password.'));
    return [versionPanel(lifecycle), afterUpgradePanel(state), sources, recent, retention, supportPanel(), exportPanel, local, team, approval];
  }
  const operationNames = { 'set-profile': 'Profile', 'set-managed-profile': 'Profile of the organization', 'record-feedback': 'Label of an entry', 'export-support': 'Support report', 'export-audit': 'Export of old log entries', 'delete-audit-segment': 'Deletion of old log entries', 'recommended-setup': 'Setup in one step', 'rotate-audit': 'Move of old log entries', 'set-personal-setting': 'Setting', 'import-policy': 'Imported policy', 'add-trust': 'New exception', 'revoke-trust': 'Changed exception', 'setup-shell': 'Shell setup', 'setup-integration': 'Agent setup', 'remove-integration': 'Agent removal' };
  async function teamConnectionPanel() {
    const section = panel('Optional team policy connection');
    section.append(paragraph('Connect only if you use a team policy server. Personal protection needs no connection or administrator access. Saving a connection does not enable team policy or enroll this device.'));
    const summary = element('div'); section.append(summary);
    let selected = null;
    function render(view) {
      selected = view.connection; section.dataset.used = String(Boolean(selected.configured));
      summary.replaceChildren(row('Saved connection', selected.endpoint_origin || 'No authority selected', selected.configured ? 'Configured' : 'Not configured'));
      if (selected.connection_id) summary.append(row('Connection ID', selected.connection_id), row('Authority ID', selected.authority_id), row('Policy ID', selected.policy_id));
      if (selected.authentication === 'authenticated_now') {
        summary.append(row('Authenticated role', selected.role || 'Unavailable'), row('Credential expiry', new Date(selected.credential_expires_unix_ms).toISOString()));
      } else summary.append(paragraph('Role and credential expiry are unavailable until an explicit authentication check.'));
      if (view.storage === 'saved_with_recovery') summary.append(paragraph('The connection was saved, but private recovery data was retained. Inspect local status before another change.', 'notice'));
      replace.input.checked = false;
    }
    const server = field('Server URL', 'url', '', 'https://policy.example.com');
    const authority = field('Authority UUID'); const policy = field('Policy UUID');
    const credential = field('Selected private credential file', 'text', '', 'Absolute local file path');
    const addresses = field('Optional fixed addresses', 'text', '', 'Up to eight IP addresses, separated by commas');
    const ca = field('Optional private CA certificate file', 'text', '', 'Absolute local file path');
    const replace = field('Replace the currently displayed connection', 'checkbox');
    server.input.maxLength = 2048; authority.input.maxLength = policy.input.maxLength = 36;
    credential.input.maxLength = ca.input.maxLength = 8192; addresses.input.maxLength = 512;
    credential.input.autocomplete = ca.input.autocomplete = 'off';
    section.append(button('Refresh local status', async () => render(await api('/api/team/connection'))), button('Authenticate selected connection', async () => render(await api('/api/team/connection/status', {refresh:true}))));
    section.append(server.label, authority.label, policy.label, credential.label, addresses.label, ca.label, replace.label);
    section.append(paragraph('The credential is read from the file you select. The token and CA contents are never displayed here. Connecting contacts the selected server to verify both UUID pins before saving.'));
    section.append(button('Authenticate and save connection', async () => {
      if (!selected) throw new Error('Load current connection status first.');
      const pinned = addresses.input.value.split(',').map(v => v.trim()).filter(Boolean);
      if (pinned.length > 8) throw new Error('Select no more than eight fixed addresses.');
      const request = {server_url:server.input.value.trim(), authority_id:authority.input.value.trim(), policy_id:policy.input.value.trim(), credential_file:credential.input.value.trim(), private_ca_file:ca.input.value.trim() || null, pinned_addresses:pinned, expected_connection_id:selected.configured && replace.input.checked ? selected.connection_id : null};
      try { render(await api('/api/team/connection/connect', request)); }
      finally { credential.input.value = ''; ca.input.value = ''; }
    }, 'primary'));
    const disconnect = field('Disconnect the currently displayed connection', 'checkbox'); section.append(disconnect.label);
    section.append(button('Disconnect', async () => {
      if (!selected?.connection_id || !disconnect.input.checked) throw new Error('Inspect and acknowledge the displayed connection before disconnecting.');
      try { render(await api('/api/team/connection/disconnect', {expected_connection_id:selected.connection_id})); }
      finally { disconnect.input.checked = false; }
    }));
    try { render(await api('/api/team/connection')); } catch (error) { summary.append(paragraph(error.message || 'Private connection state is unavailable.', 'notice')); }
    return section;
  }
  async function teamEnrollmentPanel() {
    const section = panel('Optional team Runtime enrollment');
    section.append(paragraph('Team policy stays off until you explicitly activate it. Activation and sync contact the saved authority using a Client credential and validate the fetched policy with repository and local restrictions. They do not send Applied reports.'));
    const summary = element('div'); const result = element('div'); section.append(summary, result);
    let current = null;
    const activate = field('Activate the displayed connection, replacing the displayed activation if present', 'checkbox');
    const disable = field('Disable the displayed activation', 'checkbox');
    const repair = field('Remove only the enrollment that is currently malformed when this action runs', 'checkbox');
    const abandon = field('Archive the displayed unresolved report; its server outcome remains unknown', 'checkbox');
    function render(view) {
      current = view; section.dataset.used = String(view.state !== 'off');
      summary.replaceChildren(row('Local Runtime', view.state), row('Selected connection ID', view.selected_connection_id || 'None'), row('Activation ID', view.activation_id || 'None'));
      const evidence = view.runtime_evidence;
      if (evidence) summary.append(row('Cached revision', evidence.revision), row('Client ID', evidence.client_id), row('Fetched', new Date(evidence.fetched_unix_ms).toISOString()));
      if (view.state === 'runtime_refused') summary.append(paragraph('Runtime is blocked by stale, invalid, changed, or competing policy inputs. Sync requires the same connection; exact disable remains available offline.', 'notice'));
      if (view.state === 'malformed' || view.state === 'storage_unavailable') summary.append(paragraph('Enrollment could not be safely admitted. Its bytes were preserved; automatic replacement is unavailable. Explicit removal applies only if the record is still malformed when the action captures it.', 'notice'));
      if (view.report?.report_id) summary.append(row('Stored report', view.report.report_id, view.report.state));
      const archives = view.report?.archived_reports || [];
      if (archives.length) summary.append(paragraph(`${archives.length} of 4 bounded report archive slots are in use.`));
      for (const archived of archives) {
        summary.append(row('Archived report', archived.report_id, archived.state), row('Archive ID', archived.archive_id));
        summary.append(button('Reconcile this archived report', () => perform('/api/team/enrollment/reconcile', {report_id:archived.report_id, archive_id:archived.archive_id})));
      }
      summary.append(paragraph(view.notice)); activate.input.checked = false; disable.input.checked = false; repair.input.checked = false; abandon.input.checked = false;
    }
    async function refresh() { render(await api('/api/team/enrollment')); }
    function selected() {
      if (!current?.selected_connection_id) throw new Error('Load a saved connection before this action.');
      return {expected_connection_id:current.selected_connection_id, expected_activation_id:current.activation_id || null};
    }
    function enrolled() { const request = selected(); if (!request.expected_activation_id) throw new Error('Load the exact activation before this action.'); return request; }
    async function perform(path, request) {
      // Preserve the returned storage outcome even when the subsequent local
      // refresh cannot complete. Never auto-retry a report after a transport error.
      const view = await api(path, request);
      result.replaceChildren(paragraph(view.notice || 'Operation completed.'), rawDetails('Inspect operation and storage outcome', view));
      if (view.local_write?.includes('unconfirmed') || view.outcome?.includes('unknown') || view.outcome === 'pending_not_sent') result.prepend(paragraph('Completion is unconfirmed. Inspect the retained local state before another explicit action.', 'notice'));
      await refresh();
    }
    section.append(button('Refresh local enrollment status', refresh), activate.label,
      button('Fetch, validate, and activate', async () => {
        if (!activate.input.checked) throw new Error('Acknowledge the displayed connection and activation first.');
        const request = selected(); activate.input.checked = false;
        await perform('/api/team/enrollment/activate', request);
      }),
      button('Fetch and sync this activation', () => perform('/api/team/enrollment/sync', enrolled())), disable.label,
      button('Disable this activation offline', async () => {
        if (!current?.activation_id || !disable.input.checked) throw new Error('Acknowledge the displayed activation first.');
        const request = {expected_activation_id:current.activation_id}; disable.input.checked = false;
        await perform('/api/team/enrollment/disable', request);
      }),
      repair.label,
      button('Remove currently malformed enrollment', async () => {
        if (!repair.input.checked) throw new Error('Acknowledge removal of the currently malformed enrollment first.');
        repair.input.checked = false;
        await perform('/api/team/enrollment/repair', {remove_malformed:true});
      }),
      paragraph('Reporting resolves actual Runtime and authenticates the same Client. The exact report is saved privately before sending. Uncertain outcomes keep that request for explicit retry, without a new sequence.'),
      button('Report actual Runtime', () => perform('/api/team/enrollment/report', {...enrolled(), retry_report_id:null})),
      button('Reconcile stored report without resending', () => {
        if (!current?.report?.report_id) throw new Error('Load an exact stored report first.');
        return perform('/api/team/enrollment/reconcile', {report_id:current.report.report_id, archive_id:current.report.archive_id || null});
      }),
      paragraph('Read-only reconciliation checks the exact request retained by the server. An unavailable or superseded report stays unknown. If Runtime has changed, explicit abandonment preserves the old request locally and permits a new report after fresh authentication; a late server commit can still cause a conflict.'),
      abandon.label,
      button('Archive unresolved report locally', async () => {
        if (current?.report?.state !== 'pending' || !abandon.input.checked) throw new Error('Inspect and acknowledge the exact pending report first.');
        const request = {report_id:current.report.report_id, acknowledge_unknown_outcome:true}; abandon.input.checked = false;
        await perform('/api/team/enrollment/abandon', request);
      }),
      button('Retry exact pending report', () => {
        if (current?.report?.state !== 'pending' || !current.report.report_id) throw new Error('Load an exact pending report before retrying.');
        return perform('/api/team/enrollment/report', {...enrolled(), retry_report_id:current.report.report_id});
      }));
    try { await refresh(); } catch (error) { summary.append(paragraph(error.message || 'Local enrollment status is unavailable.', 'notice')); }
    return section;
  }
  function teamRolloutPanel() {
    const section = panel('Review a team policy rollout');
    section.append(paragraph('A publisher can review selected workflows, then publish to the exact server revision shown. Device activation is separate. This panel contacts your server only after an explicit action.'));
    const yamlLabel = element('label', 'Proposed policy YAML'); const yaml = element('textarea'); yaml.rows = 6; yaml.maxLength = 12000; yaml.setAttribute('aria-label', 'Proposed policy YAML'); yamlLabel.append(yaml);
    const workflowLabel = element('label', 'Workflows, one command per line'); const workflows = element('textarea'); workflows.rows = 4; workflows.maxLength = 12000; workflows.setAttribute('aria-label', 'Team policy workflows'); workflowLabel.append(workflows);
    const shell = select('Workflow shell', [['posix','Bash / Zsh / POSIX'],['fish','Fish'],['powershell','PowerShell'],['cmd','Windows CMD']]);
    const interactive = field('Workflows run interactively', 'checkbox');
    const id = field('Stored rollout operation ID'); id.input.maxLength = 36;
    let pending = null;
    section.append(yamlLabel, workflowLabel, shell.label, interactive.label,
      paragraph('Browser requests are limited to 16 KiB in total. Use the CLI for larger policy documents. Workflows are inspected; these commands are never executed.', 'muted'),
      button('Prepare impact review', async () => {
        if (!pending) pending = {operation_id:crypto.randomUUID(),change:{yaml:yaml.value,commands:workflows.value.split('\n').map(c => c.trim()).filter(Boolean),shell:shell.input.value,interactive:interactive.input.checked}};
        id.input.value = pending.operation_id;
        if (new TextEncoder().encode(JSON.stringify(pending)).length > 16000) { pending = null; throw new Error('This review exceeds the browser request limit. Use tirith policy team rollout prepare with a local policy file.'); }
        const selected = pending;
        await requestDialog(() => api('/api/team/rollout/prepare', selected), view => { if (pending === selected) pending = null; yaml.value = ''; showTeamRollout(view); });
      }, 'primary'), id.label,
      button('Inspect stored review', () => requestDialog(() => api('/api/team/rollout/show',{operation_id:id.input.value.trim(),refresh:false}), view => { if (pending?.operation_id === view.operation_id) pending = null; showTeamRollout(view); })),
      button('Refresh server operation status', () => requestDialog(() => api('/api/team/rollout/show',{operation_id:id.input.value.trim(),refresh:true}), showTeamRollout)),
      button('Fetch client rollout reports', () => requestDialog(() => api('/api/team/rollout/fleet',{}), view => {
        showDialog('Team client reports', view); operationContent.prepend(paragraph(view.notice, 'notice'));
        for (const client of view.fleet?.clients || []) operationContent.append(row(client.client_id, client.report ? `Reported revision ${client.report.applied_revision}` : 'No report received', client.status));
      })));
    section.append(paragraph('If a response is lost, keep the displayed operation ID and inspect it before preparing another review. No review or retry approves a policy or exception automatically.', 'muted'));
    return section;
  }
  function showTeamRollout(view) {
    showDialog(view.kind === 'rollback' ? 'Review team policy rollback' : 'Review team policy publication', view);
    operationContent.prepend(paragraph(view.notice, 'notice'), row('Operation', view.operation_id, view.phase), row('Expected server revision', view.expected_revision), row('Reviewed workflows', `${view.impact_review?.workflows?.length || 0} selected workflows`, view.historical_evidence?.review_freshness || 'Unavailable'));
    const observations = {
      authenticated_exact_intent_observation: 'The server confirmed the outcome for this exact request.',
      server_has_no_record_at_this_observation: 'The server has no matching record at this time.',
      submission_journal_durability_unconfirmed_no_server_mutation_sent: 'The local pending request could not be confirmed durable. No server change was sent.',
      submission_outcome_not_confirmed: 'The server outcome is uncertain. Refresh this exact request before another action.'
    };
    if (view.current_observation) operationContent.append(paragraph(observations[view.current_observation] || 'The server outcome could not be confirmed.', 'notice'));
    if (view.last_operation_observation) operationContent.append(row('Server outcome', view.last_operation_observation.failure_code || view.last_operation_observation.published_revision || 'No committed revision', view.last_operation_observation.outcome));
    for (const workflow of view.impact_review?.workflows || []) operationContent.append(row(workflow.id, `${workflow.before} → ${workflow.proposed}`, workflow.comparison_available ? workflow.change : 'Comparison unavailable'));
    for (const exception of view.impact_review?.exceptions || []) operationContent.append(row(exception.id, exceptionExpiryLabel(exception), exception.proposed));
    const request = {operation_id:view.operation_id,review_id:view.review_id,rollback:view.kind === 'rollback'};
    if (['prepared','submitted'].includes(view.phase) && view.historical_evidence?.review_freshness === 'recent') {
      const reviewed = field('I reviewed this policy, its workflow impact and unavailable evidence', 'checkbox'); operationContent.append(reviewed.label);
      operationActions.append(button(view.kind === 'rollback' ? 'Apply reviewed rollback' : 'Publish reviewed policy', async () => {
        if (!reviewed.input.checked) throw new Error('Review and acknowledge this exact policy before submitting it.');
        await requestDialog(() => api('/api/team/rollout/apply',request),showTeamRollout);
      }, 'primary'));
    }
    operationActions.append(button('Refresh this operation', () => requestDialog(() => api('/api/team/rollout/show',{operation_id:view.operation_id,refresh:true}),showTeamRollout)));
    if (view.kind === 'publication' && view.last_operation_observation?.rollback_eligible) {
      const operationId = crypto.randomUUID();
      operationActions.append(button('Prepare rollback review', () => requestDialog(() => api('/api/team/rollout/rollback-plan',{operation_id:operationId,publication_id:view.operation_id}),showTeamRollout)));
      operationContent.append(paragraph('Rollback availability is rechecked on the server. Another publication or an expired window prevents rollback.', 'muted'));
    }
  }
  function supportPanel() {
    const support = panel('Prepare a support report');
    const operations = field('Operation IDs', 'text', '', 'Optional, from Saved changes, separated by commas');
    const incidents = field('Incident event IDs', 'text', '', 'Optional, from the details of an entry in Activity');
    const selected = input => input.value.split(',').map(value => value.trim()).filter(Boolean);
    support.append(paragraph('The report holds only the entries and changes whose IDs you give here. You see it before you download it. Secrets that Tirith recognizes are removed, and nothing is sent anywhere.'), operations.label, incidents.label,
      button('Preview support report', async () => {
        const selection = {operation_ids: selected(operations.input), incident_ids: selected(incidents.input)};
        await requestDialog(() => api('/api/support/preview', selection), value => {
        showDialog('Review support report', value);
        operationContent.prepend(paragraph(value.notice, 'notice'));
        operationActions.append(button('Download with fresh redaction', async () => download('tirith-support.json', await api('/api/support/preview', selection)), 'primary'));
        });
      }));
    return support;
  }
  function download(filename, value) { const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' })); const link = element('a'); link.href = url; link.download = filename; document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000); }
  function ageText(hours) { return hours < 1 ? 'less than an hour ago' : hours < 48 ? `${amount(Math.round(hours), 'hour', 'hours')} ago` : `${Math.round(hours / 24)} days ago`; }
  // With the automatic refresh off, the program calls no list old. Two days is
  // its limit for the default setting.
  function threatDbStatus(fresh) { return fresh.status === 'ok' && fresh.refresh_interval_hours === 0 && fresh.age_hours > 48 ? 'stale' : fresh.status; }
  function threatDbBadge(fresh) { const status = threatDbStatus(fresh); return status === 'ok' ? badge('Up to date', 'ok') : badge(lookup({ stale: 'Old', not_installed: 'Not downloaded', error: 'Cannot be used' }, status, status), 'warning'); }
  function threatDbText(fresh) {
    if (!fresh.installed) return 'Not downloaded yet. Until then Tirith does not recognize known malicious packages and sites.';
    if (fresh.error) return `Tirith cannot use the list: ${fresh.error}`;
    const counts = fresh.counts;
    return `${counts ? `It knows ${amount(counts.packages, 'package', 'packages')}, ${amount(counts.hostnames, 'host name', 'host names')} and ${amount(counts.ips, 'IP address', 'IP addresses')}. ` : ''}${fresh.age_hours == null ? '' : `Built ${ageText(fresh.age_hours)}.`}`;
  }
  function lastThreatDbCheck(fresh) {
    const last = fresh.last_update; if (!last) return row('Last check', 'No check has been saved yet.');
    const when = localTime(last.checked_at * 1000);
    if (last.status === 'complete') return row('Last check', `${when}. No problem.`);
    if (last.status === 'partial') return row('Last check', `${when}. The signed list is there, but an extra list did not load. Try again with the button below.`, badge('Partly done', 'warning'));
    return row('Last check', `${when}. The last update did not work${last.consecutive_failures > 1 ? ` (${last.consecutive_failures} times in a row)` : ''}. ${fresh.installed && !fresh.error ? 'Tirith keeps using the list that it has. ' : ''}Try again with the button below.`, badge('Failed', 'warning'));
  }
  // One refresh runs at a time; a view that opens while it runs follows it.
  function threatDbButton(label, finished) {
    const state = element('p', '', 'notice'); state.hidden = true; state.setAttribute('role', 'status');
    const action = button(label, () => {
      if (!threatDbRefresh) threatDbRefresh = api('/api/threatdb/refresh', {}, true, 300000).finally(() => { threatDbRefresh = null; });
      return follow(threatDbRefresh);
    }, 'primary');
    async function follow(pending) {
      state.textContent = 'Refreshing the signed threat database…'; state.hidden = false; action.disabled = true;
      try {
        const result = await pending;
        // Report in place; a late result never opens or replaces a dialog.
        if (state.isConnected) await finished(result);
      } catch (error) {
        state.textContent = `Refresh did not complete: ${error.message}`;
        throw error;
      } finally { action.disabled = false; }
    }
    if (threatDbRefresh) follow(threatDbRefresh).catch(() => {});
    return { action, state };
  }
  function threatDbFreshness(fresh, outcome = '') {
    const section = element('div');
    const interval = fresh.refresh_interval_hours ? `Tirith refreshes it about every ${amount(fresh.refresh_interval_hours, 'hour', 'hours')} while you use it.` : 'The automatic refresh is off. Tirith learns about new malicious packages and sites only when you refresh the list yourself.';
    const refresh = threatDbButton('Refresh threat DB now', result => section.replaceWith(threatDbFreshness(result.freshness, 'Refreshed. The signed threat database is current.')));
    if (outcome) { refresh.state.textContent = outcome; refresh.state.hidden = false; }
    section.append(row('State', threatDbText(fresh), threatDbBadge(fresh)), lastThreatDbCheck(fresh),
      row('Automatic refresh', interval, '', [button('Change how often', changeRefreshInterval)]), refresh.state, refresh.action,
      commandRow('From a terminal', 'Does the same as this button.', 'tirith threat-db update'),
      commandRow('Where the entries come from', 'Lists every source and how many entries it has, for example OpenSSF Malicious Packages, GitHub advisories, RustSec and Emerging Threats.', 'tirith threat-db sources'),
      rawDetails('All details about the threat database', fresh));
    return section;
  }
  async function changeRefreshInterval() {
    await navigate('protection'); const setting = document.querySelector('#advanced-setting'); if (!setting) return;
    setting.value = 'auto_update_hours'; setting.dispatchEvent(new Event('change')); setting.scrollIntoView({ block: 'center' }); setting.focus({ preventScroll: true });
  }
  function invalidateDialog() { clearTimeout(pollTimer); activeOperation = null; return ++dialogGeneration; }
  // The pages below show a state that a finished change can alter. Activity and
  // Settings keep what you typed or opened; Refresh reads them again.
  function dialogClosed() {
    invalidateDialog();
    if (opener?.isConnected && (document.activeElement === document.body || dialog.contains(document.activeElement))) opener.focus({ preventScroll: true });
    if (!settingsChanged) return;
    settingsChanged = false;
    if (['overview', 'protection', 'exceptions', 'integrations'].includes(currentPage)) navigate(currentPage);
  }
  function showDialog(title, value) { const epoch = invalidateDialog(); renderDialog(title, value); return epoch; }
  async function requestDialog(load, render) {
    const epoch = invalidateDialog();
    let value;
    try { value = await load(); }
    catch (error) { if (dialogGeneration === epoch) throw error; return; }
    if (dialogGeneration === epoch) render(value);
  }
  function operationContext(kind, id) {
    if (!activeOperation || activeOperation.kind !== kind || activeOperation.id !== id) {
      invalidateDialog();
      activeOperation = {kind, id, epoch:dialogGeneration, sequence:0, mutations:new Map()};
    }
    return activeOperation;
  }
  function currentOperation(context) { return dialog.open && activeOperation === context && dialogGeneration === context.epoch; }
  function renderDialog(title, value) {
    clearTimeout(pollTimer); document.querySelector('#operation-title').textContent = title;
    operationContent.replaceChildren(); operationActions.replaceChildren();
    if (value.kind === 'profile_preview') {
      operationContent.append(paragraph(value.selection?.name ? `Profile: ${lookup(profileNames, value.selection.name, value.selection.name)}` : 'Removes the settings that the profile added.'), paragraph(`File: ${value.target}`, 'muted'), paragraph('Nothing has changed yet. A project or your organization can still make Tirith stricter.'));
      const about = profileTexts.find(([name]) => name === value.selection?.name); if (about) operationContent.append(paragraph(about[1]));
      const table = element('table', undefined, 'profile-diff'); const titles = ['Setting', 'Your value before', 'Your value after', 'Effective now and source'];
      const head = element('tr'); for (const title of titles) head.append(element('th', title));
      const heading = element('thead'); heading.append(head); table.append(heading); const body = element('tbody'); table.append(body);
      for (const change of value.field_changes || []) {
        const entry = element('tr'); const effective = element('td'); effective.append(policyFieldControl(change.control));
        const cells = [element('td', change.field), element('td', policyValue(change.before)), element('td', policyValue(change.after)), effective];
        cells.forEach((cell, index) => { cell.dataset.label = titles[index]; entry.append(cell); }); body.append(entry);
      }
      const scroll = element('div', undefined, 'table-scroll'); scroll.append(table); operationContent.append(scroll);
      operationContent.append(paragraph('These are your own values. Tirith reads the values in effect again after the change.', 'notice'));
      if (value.custom_overrides?.length) operationContent.append(paragraph(`Your own settings that stay: ${value.custom_overrides.join(', ')}`, 'notice'));
    } else if (value.kind === 'personal_setting_preview') {
      operationContent.append(paragraph(`Setting: ${value.field}`), paragraph(`File: ${value.target}`, 'muted'), row('Your value before', 'Before this change', policyValue(value.before)), row('Your value after', 'Nothing has changed yet', policyValue(value.after)), policyFieldControl(value.control));
    } else if (value.semantics === 'trust_eligibility_only') {
      operationContent.append(paragraph('This shows whether the exception can be used. Another rule can still stop a command. No command was checked.'));
    } else if (value.detail || value.error) {
      if (value.detail) operationContent.append(paragraph(value.detail, 'notice'));
      if (value.error) operationContent.append(paragraph(value.error, 'notice'));
    }
    operationContent.append(rawDetails('Inspect complete details', value));
    if (!dialog.open) dialog.showModal();
  }
  async function plan(intent) {
    if (pendingPlan && JSON.stringify(pendingPlan.intent) !== JSON.stringify(intent)) {
      showDialog('Resolve the pending plan first', { operation_id: pendingPlan.operation_id, detail: 'The previous response was not received. Inspect or retry that exact stored request before preparing another change.' });
      pendingPlanActions(); return;
    }
    if (!pendingPlan) pendingPlan = { operation_id: crypto.randomUUID(), intent };
    await submitPendingPlan();
  }
  function pendingPlanActions(pending = pendingPlan) {
    operationActions.append(button('Retry the same request', () => { if (pendingPlan !== pending) throw new Error('This request is no longer pending. Inspect its saved ID.'); return submitPendingPlan(); }, 'primary'), button('Inspect stored operation', () => requestDialog(
      () => api('/api/operations', {operation_id:pending.operation_id, action:'status'}),
      result => { if (pendingPlan === pending) pendingPlan = null; showDialog('Saved operation', result); displayOperation(result); }
    )), button('Leave this plan unapplied', () => { if (pendingPlan === pending) pendingPlan = null; dialog.close(); }));
  }
  async function submitPendingPlan() {
    const pending = pendingPlan;
    if (!pending) throw new Error('No pending request remains. Inspect its saved operation ID.');
    const epoch = showDialog('Preparing change plan', {operation_id:pending.operation_id});
    if (!planRequest || planRequest.pending !== pending) planRequest = {pending, promise:api('/api/plans', {operation_id:pending.operation_id, ...pending.intent})};
    const request = planRequest;
    try {
      const value = await request.promise;
      if (pendingPlan === pending) pendingPlan = null;
      if (dialogGeneration !== epoch) return;
      showDialog(value.unchanged || value.operation === null ? 'No change required' : 'Review change plan', value);
      if (value.operation) {
        if (value.impact) {
          value.operation.impact_review = value.impact;
          value.operation.impact_observation = value.live?.impact_observation;
        }
        displayOperation(value.operation, value.preview);
        if (value.kind === 'audit_rotation_plan' && value.preview) operationContent.prepend(paragraph(`Retain ${value.preview.retained_records} records (${value.preview.retained_bytes} bytes). ${value.preview.signed_segment ? 'The signed segment was verified.' : 'This segment has no signed-chain proof.'} Undo is available only before additional records are appended.`, 'notice'));
      }
    } catch (error) {
      if (error.refused && pendingPlan === pending) pendingPlan = null;
      if (dialogGeneration !== epoch) return;
      if (error.refused) {
        showDialog('Tirith did not accept this change', {detail:'Nothing was changed.', error:error.message, diagnostics:error.diagnostics});
        operationContent.lastChild.before(...error.diagnostics.map(text => paragraph(text, 'notice'))); return;
      }
      showDialog('Plan response unavailable', {operation_id:pending.operation_id, detail:'The request may have been stored. Retrying uses the same operation ID and original intent.', error:error.message});
      pendingPlanActions(pending);
    } finally { if (planRequest === request) planRequest = null; }
  }
  // A finished apply or undo (and each of its steps) that retained platform
  // recovery material carries `recovery`; show it as part of the state label.
  function shownState(item) { return item.recovery ? `${item.state}-with-recovery` : item.state; }
  const nextSteps = { 'recommended-setup': 'The change was saved. Open a new terminal to use it, and restart Claude Code if you included it.', 'setup-shell': 'The change was saved. Open a new terminal to use it.', 'setup-integration': 'The change was saved. Restart the agent to use it.' };
  function displayOperation(operation, preview) {
    if (['completed', 'undone', 'partially-applied', 'recovery-required'].includes(operation.state) && !operation.no_op) settingsChanged = true;
    const context = operationContext('settings', operation.operation_id); clearTimeout(pollTimer); operationContent.replaceChildren(badge(operation.no_op ? 'unchanged' : shownState(operation))); operationActions.replaceChildren();
    context.readbackSequence = (context.readbackSequence || 0) + 1;
    if (preview) context.policyFields = preview.field ? [preview.field] : (preview.field_changes || []).map(change => change.field);
    const descriptions = { planned: 'Look at the files and changes below. Nothing has changed yet.', running: 'The change goes on if you close this page.', completed: operation.testing_bash ? 'The change was saved. Tirith now tests whether it can block in this Bash. Open a new terminal when the test has ended, in about 10 seconds: one that you open before that only warns.' : lookup(nextSteps, operation.kind, 'The change was saved.'), 'completed-with-recovery': 'The change was saved, with recovery material retained. Inspect the details before cleanup.', undone: 'The change was undone. Your other settings stay as they are.', 'undone-with-recovery': 'Undo completed with recovery material retained.', 'refresh-required': 'Inputs changed. Refresh and review a new plan before continuing.', 'recovery-required': 'The operation needs recovery. Inspect its steps; do not assume every change was applied.', 'partially-applied': 'Only some steps completed. Inspect the recorded result before another action.', cancelled: 'The operation was cancelled.', 'cancel-requested': 'Cancellation was requested. Already completed steps remain recorded.' };
    operationContent.append(paragraph(operation.no_op ? 'No settings needed changing. This result is saved so retries cannot turn it into a different change.' : descriptions[shownState(operation)] || 'Inspect the stored operation state.'));
    if (operation.detail) operationContent.append(paragraph(operation.detail, 'notice'));
    if (operation.irreversible) operationContent.append(paragraph('This operation permanently deletes retained records. A checkpoint and tombstone remain, but these records cannot be restored by undo.', 'notice'));
    if (operation.impact_review) {
      const impact = operation.impact_review;
      const authority = {personal_user:'Personal', local_managed:'Organization', remote_managed:'Remote organization'}[impact.scope] || 'Selected authority';
      operationContent.append(paragraph(`${authority} profile impact: ${impact.counts.unchanged} unchanged, ${impact.counts.more_restrictive} more restrictive, ${impact.counts.less_restrictive} less restrictive, ${impact.counts.unavailable} comparisons unavailable.`),
        paragraph(`Exception review: ${impact.counts.expired_exceptions} expired; ${impact.counts.unowned_exceptions} without verified ownership. Review captured ${impact.evaluated_at}.`, 'muted'),
        paragraph('This historical review does not prove execution, remote publication, or adoption by other clients. Missing evidence remains unavailable.', 'notice'),
        rawDetails('Inspect workflow impact, exception ownership and unavailable evidence', impact));
      const observation = operation.impact_observation;
      if (observation?.schema_version === 1) {
        const freshness = {recent:'Recent', stale:'Stale', invalid_timestamp:'Future-dated review'}[observation.review_freshness] || 'Unavailable';
        operationContent.append(paragraph(`Historical evidence age: ${freshness}. Checked ${observation.checked_at}.`, 'muted'));
        if (observation.expiries_reached_since_review !== null) operationContent.append(paragraph(`Recorded exceptions whose expiry time has passed since this review: ${observation.expiries_reached_since_review}.`, 'muted'));
        operationContent.append(paragraph(`Captured client timestamps: ${observation.stale_client_timestamps} stale, ${observation.future_client_timestamps} future-dated, ${observation.missing_client_timestamps} missing. These age checks do not contact clients or recheck current exceptions.`, 'notice'));
      } else {
        operationContent.append(paragraph('Read-time evidence age is unavailable. Inspect the captured timestamps; current exceptions and client adoption have not been rechecked.', 'notice'));
      }
    }
    for (const step of operation.steps || []) operationContent.append(row(step.description, step.target, shownState(step)));
    operationContent.append(rawDetails('Stored operation and recovery details', operation), paragraph(`Operation ID: ${context.id}`, 'muted'));
    if (['set-profile','set-managed-profile','set-personal-setting','recommended-setup','import-policy'].includes(operation.kind) && ['completed','undone'].includes(operation.state)) {
      const readback = panel('Values in effect now'); readback.append(paragraph('Reading the policy…', 'muted')); operationContent.append(readback);
      readEffectivePolicy(context, context.readbackSequence, readback);
    }
    if (!operation.no_op && !operation.presentation_incomplete && operation.state === 'planned') operationActions.append(button('Apply reviewed change', () => act(context, 'apply'), 'primary'));
    if (['planned','running','waiting','queued','cancel-requested'].includes(operation.state)) operationActions.append(button('Request cancellation', () => act(context, 'cancel')));
    if (!operation.irreversible && !operation.no_op && !operation.presentation_incomplete && operation.state === 'completed') operationActions.append(button('Undo owned change', () => act(context, 'undo')));
    operationActions.append(button('Refresh stored status', () => act(context, 'status')));
    if (operation.testing_bash || ['running','waiting','queued','cancel-requested'].includes(operation.state)) pollTimer = setTimeout(() => act(context, 'status').catch(showError), operation.testing_bash ? 3000 : 1500);
  }
  async function readEffectivePolicy(context, sequence, target) {
    const actionSequence = context.sequence;
    try {
      const effective = await api('/api/policy', undefined, false);
      if (!currentOperation(context) || context.sequence !== actionSequence || context.readbackSequence !== sequence || !target.isConnected) return;
      target.replaceChildren(element('h2', 'Values in effect now'), paragraph('Tirith read these values again after the change.', 'muted'));
      if (effective.diagnostics?.length) target.append(paragraph(effective.diagnostics.join('\n'), 'notice'));
      if (effective.personal_controls_omitted) target.append(paragraph('Field summaries are unavailable because this policy response is large. The full policy below shows every value.', 'notice'));
      const fields = context.policyFields?.length ? context.policyFields : ['strict_warn','allow_bypass_env','fail_mode','paranoia','scan.require_complete'];
      for (const field of [...new Set(fields)].slice(0, 32)) {
        const control = effective.personal_controls?.[field];
        target.append(element('h3', field), policyFieldControl(control));
      }
      target.append(rawDetails('Every value and where it comes from', effective));
    } catch (error) {
      if (!currentOperation(context) || context.sequence !== actionSequence || context.readbackSequence !== sequence || !target.isConnected) return;
      target.replaceChildren(element('h2', 'Values in effect now'), paragraph(`The values could not be read: ${error.message}. The saved result above is not affected.`, 'notice'));
    }
  }
  async function act(context, action) {
    if (!currentOperation(context)) return;
    clearTimeout(pollTimer);
    if (action === 'status' && context.mutations.size) return;
    if (context.mutations.has(action)) return context.mutations.get(action);
    if (action !== 'status' && action !== 'cancel' && context.mutations.size) throw new Error('An action is being submitted for this operation. Its cancellation control remains available.');
    const sequence = ++context.sequence;
    const request = (async () => {
      let value;
      try { value = await api('/api/operations', {operation_id:context.id, action}); }
      catch (error) { if (currentOperation(context) && sequence === context.sequence) throw error; return; }
      if (!currentOperation(context) || sequence !== context.sequence) return;
      if (value.operation_id !== context.id) throw new Error('The response identifies a different operation. Inspect the original stored ID.');
      displayOperation(value);
    })();
    if (action === 'status') return request;
    context.mutations.set(action, request);
    try { await request; }
    finally {
      context.mutations.delete(action);
      // A cancellation can overtake an apply response. Reconcile once all
      // submitted mutations settle instead of accepting the older snapshot.
      if (currentOperation(context) && !context.mutations.size) { clearTimeout(pollTimer); pollTimer = setTimeout(() => act(context, 'status').catch(showError), 0); }
    }
  }
  document.querySelector('#close-dialog').addEventListener('click', () => { dialog.close(); dialogClosed(); }); dialog.addEventListener('close', dialogClosed);
  // A button inside the page disappears with it. Focus the same button of the
  // new content, or else the page title. In a list, a button with the same text
  // can belong to another entry, so that text must stand alone before and after.
  function replacePage(nodes) {
    const active = document.activeElement; const lost = opener && content.contains(opener) && (active === document.body || content.contains(active));
    const name = lost ? opener.textContent : ''; const named = () => [...content.querySelectorAll('button')].filter(node => node.textContent === name);
    const before = named(); content.replaceChildren(...nodes);
    if (!lost) return;
    const after = named();
    if (before.length === 1 && after.length === 1) after[0].focus({ preventScroll: true }); else document.querySelector('#title').focus();
  }
  async function navigate(page) {
    const run = ++generation; currentPage = page; notice.hidden = true;
    document.querySelector('#title').textContent = pages[page][0]; document.querySelector('#subtitle').textContent = pages[page][1];
    for (const node of document.querySelectorAll('[data-page]')) { if (node.dataset.page === page) node.setAttribute('aria-current', 'page'); else node.removeAttribute('aria-current'); }
    content.setAttribute('aria-busy', 'true');
    try { const nodes = await ({ overview, activity, protection, exceptions, integrations, settings })[page](); if (generation === run) replacePage(nodes); }
    catch (error) { if (generation === run) { replacePage([paragraph('This view could not be refreshed. Saved changes are not affected.', 'empty')]); showError(error); } }
    finally { if (generation === run) content.setAttribute('aria-busy', 'false'); }
  }
  for (const node of document.querySelectorAll('[data-page]')) node.addEventListener('click', () => navigate(node.dataset.page));
  document.querySelector('.brand').addEventListener('click', event => { event.preventDefault(); navigate('overview'); });
  document.querySelector('#refresh').addEventListener('click', () => navigate(currentPage));
  async function signIn() {
    const response = await fetch('/api/session/exchange', { method: 'POST', cache: 'no-store', credentials: 'omit', redirect: 'error',
      headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code }) });
    const value = await response.json();
    if (!response.ok) throw new Error(value.error || 'This dashboard link was already used or has expired. Run tirith dashboard again.');
    token = value.token; csrf = value.csrf;
    return value;
  }
  async function start() {
    if (!/^[a-f0-9]{64}$/i.test(code)) throw new Error('Open this dashboard with tirith dashboard. Each link signs in once; it is never requested from another website.');
    const session = await signIn();
    document.querySelector('#session-state').textContent = `Tirith ${session.version} · this page signs out in ${Math.floor(session.expires_in_seconds / 60)} minutes`;
    await navigate('overview');
  }
  start().catch(error => { content.replaceChildren(paragraph('The local session is unavailable. Reopen it from your terminal with tirith dashboard.', 'empty')); content.setAttribute('aria-busy','false'); showError(error); });
})();
