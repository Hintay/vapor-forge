// @ts-check
(function() {
  try {
    const bridge = window.VaporForgeUIBridge;
    if (!bridge || typeof bridge.registerFeatureOnce !== 'function') return;

    /**
     * @typedef {Object} UpdateState
     * @property {'offer'|'working'|'installed'|'failed'|'manual'} phase
     * @property {string} version
     * @property {string} current
     * @property {string} notes
     * @property {string} url
     * @property {string} token
     * @property {string} detail
     */

    bridge.registerFeatureOnce('update-dialog', function(bridge) {
      const state = {
        jsx: null,
        react: null,
        focusable: null,
        modal: null,
        windowStore: null,
        /** @type {UpdateState|null} */
        update: null,
        /** Re-renders the open dialog with the current state. */
        refresh: null,
        root: null,
        handle: null,
        opening: false,
        language: 'english',
        languageReady: false,
        languagePromise: null
      };

      function finishLanguage(language) {
        if (language === 'sc_schinese') language = 'schinese';
        const locales = bridge.resources.updateDialogLocales || {};
        state.language = locales[language] ? language : 'english';
        state.languageReady = true;
        bridge.tryReady();
      }

      function ensureLanguage() {
        if (state.languageReady || state.languagePromise) return;
        try {
          const settings = window.SteamClient && window.SteamClient.Settings;
          if (!settings || typeof settings.GetCurrentLanguage !== 'function') {
            finishLanguage('english');
            return;
          }
          state.languagePromise = Promise.resolve(settings.GetCurrentLanguage()).then(function(language) {
            finishLanguage(String(language || 'english').toLowerCase());
          }).catch(function(error) {
            bridge.log('update dialog language error: ' + error);
            finishLanguage('english');
          });
        } catch (error) {
          bridge.log('update dialog language error: ' + error);
          finishLanguage('english');
        }
      }

      function translate(key, values) {
        const locales = bridge.resources.updateDialogLocales || {};
        const english = locales.english || {};
        const messages = locales[state.language] || english;
        const message = messages[key] || english[key] || key;
        if (!values) return message;
        return message.replace(/\{([a-z_]+)\}/g, function(match, name) {
          return Object.prototype.hasOwnProperty.call(values, name) ? String(values[name]) : match;
        });
      }

      function isOpen() {
        return state.opening || !!(state.root && state.root.isConnected);
      }

      function closeDialog() {
        const handle = state.handle;
        state.handle = null;
        state.root = null;
        state.refresh = null;
        try {
          if (handle && typeof handle.Close === 'function') handle.Close();
        } catch (_) {}
      }

      function steamUrl(url) {
        try {
          window.SteamClient.URL.ExecuteSteamURL('steam://openurl/' + url);
        } catch (error) {
          bridge.log('update dialog url error: ' + error);
        }
      }

      function startUpdate() {
        const update = state.update;
        if (!update || !/^[0-9a-f]{64}$/.test(update.token)) return;
        try {
          window.SteamClient.Apps.VaporForgeUpdate(update.token);
          state.update = Object.assign({}, update, { phase: 'working', token: '', detail: '' });
        } catch (error) {
          bridge.log('update start error: ' + error);
          state.update = Object.assign({}, update, { phase: 'failed', detail: String(error) });
        }
        notify();
      }

      function restartSteam() {
        try {
          window.SteamClient.User.StartRestart(false);
        } catch (error) {
          bridge.log('update restart error: ' + error);
        }
      }

      function later() {
        if (typeof bridge.removeBellEntry === 'function') bridge.removeBellEntry('update');
        closeDialog();
      }

      /** The buttons of each phase, the primary one last. */
      function buttonsFor(update) {
        const release = { label: 'release_page', run: function() { steamUrl(update.url); } };
        switch (update.phase) {
          case 'offer':
            return [
              { label: 'later', run: later },
              release,
              { label: 'update', run: startUpdate, primary: true }
            ];
          case 'working':
            return [{ label: 'close', run: closeDialog }];
          case 'installed':
            return [
              { label: 'later', run: later },
              { label: 'restart', run: restartSteam, primary: true }
            ];
          case 'failed':
            return [
              { label: 'close', run: closeDialog },
              release,
              { label: 'retry', run: startUpdate, primary: true }
            ];
          default:
            return [
              { label: 'close', run: closeDialog },
              Object.assign({}, release, { primary: true })
            ];
        }
      }

      function statusFor(update) {
        switch (update.phase) {
          case 'working': return translate('working');
          case 'installed': return translate('installed');
          case 'failed': return translate('failed', { detail: update.detail });
          case 'manual': return translate('manual', { detail: update.detail });
          default: return '';
        }
      }

      function notify() {
        if (typeof state.refresh === 'function') state.refresh(state.update);
      }

      /** Markdown inline markup reduced to its text. */
      function plainInline(text) {
        return text
          .replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1')
          .replace(/`([^`]*)`/g, '$1')
          .replace(/(\*\*|__)(.*?)\1/g, '$2');
      }

      /** The release notes as elements: headings, list items and paragraphs. */
      function notesElements(markdown) {
        const jsx = state.jsx;
        return String(markdown).replace(/\r\n/g, '\n').split('\n').map(function(line, index) {
          const heading = /^#{1,6}\s+(.*)$/.exec(line);
          const item = /^(\s*)[-*+]\s+(.*)$/.exec(line);
          if (heading) {
            return jsx.jsx('div', {
              style: { fontSize: '14px', fontWeight: '600', color: '#f2f2f2', margin: '10px 0 4px' },
              children: plainInline(heading[1])
            }, index);
          }
          if (item) {
            const indent = 14 + Math.min(item[1].length, 8) * 6;
            return jsx.jsx('div', {
              style: { paddingLeft: indent + 'px', textIndent: '-12px', margin: '2px 0' },
              children: '• ' + plainInline(item[2])
            }, index);
          }
          if (line.trim()) {
            return jsx.jsx('div', { style: { margin: '2px 0' }, children: plainInline(line) }, index);
          }
          return jsx.jsx('div', { style: { height: '6px' } }, index);
        });
      }

      // Buttons are Steam's own focusable panels, so a controller can reach
      // them: activation covers both the mouse and the A button, and the
      // highlighted one carries the gpfocus class.
      const FOCUS_CSS =
        '[data-vapor-update] .vf-update-button.gpfocus{outline:2px solid #fff;outline-offset:2px}' +
        '[data-vapor-update] .vf-update-notes.gpfocus{border-color:#66c0f4 !important}';

      function UpdateBody(props) {
        const jsx = state.jsx;
        const React = state.react;
        const Focusable = state.focusable;
        const [update, setUpdate] = React.useState(state.update);
        React.useEffect(function() {
          state.refresh = setUpdate;
          return function() {
            if (state.refresh === setUpdate) state.refresh = null;
          };
        }, []);
        if (!update) return null;
        const status = statusFor(update);
        const buttons = buttonsFor(update).map(function(button) {
          return jsx.jsx(Focusable, {
            className: 'vf-update-button',
            onActivate: button.run,
            autoFocus: !!button.primary,
            style: {
              minWidth: '96px', height: '38px', padding: '0 16px', borderRadius: '3px',
              cursor: 'pointer', fontSize: '14px', color: '#fff', display: 'flex',
              alignItems: 'center', justifyContent: 'center', boxSizing: 'border-box',
              border: button.primary ? '0' : '1px solid #69727d',
              backgroundColor: button.primary ? '#1a9fff' : '#343941',
              fontWeight: button.primary ? '600' : '400'
            },
            children: translate(button.label)
          }, update.phase + ':' + button.label);
        });
        return jsx.jsxs(Focusable, {
          'data-vapor-update': '1',
          'flow-children': 'column',
          onCancel: closeDialog,
          ref: function(node) { state.root = node && (node.nodeType ? node : null); },
          style: {
            width: 'min(600px, calc(100vw - 48px))', height: 'calc(100vh - 48px)',
            maxHeight: '480px', display: 'flex', flexDirection: 'column',
            backgroundColor: '#202328', color: '#f2f2f2', boxSizing: 'border-box',
            padding: '24px', fontFamily: 'Motiva Sans, Arial, sans-serif',
            boxShadow: '0 12px 48px rgba(0, 0, 0, 0.6)'
          },
          children: [
            jsx.jsx('style', { children: FOCUS_CSS }, 'css'),
            jsx.jsx('div', {
              style: { fontSize: '22px', fontWeight: '600', marginBottom: '6px' },
              children: translate('title')
            }, 'title'),
            jsx.jsx('div', {
              style: { color: '#b8bdc3', fontSize: '14px', marginBottom: '14px' },
              children: translate('versions', { current: update.current, version: update.version })
            }, 'versions'),
            jsx.jsx(Focusable, {
              className: 'vf-update-notes',
              focusable: true,
              noFocusRing: true,
              style: {
                flex: '1 1 auto', minHeight: '120px', overflow: 'auto', wordBreak: 'break-word',
                padding: '12px 14px', backgroundColor: '#292d33', border: '1px solid #3d434b',
                borderRadius: '3px', color: '#d6d9dc', fontSize: '13px', lineHeight: '19px'
              },
              children: update.notes ? notesElements(update.notes) : translate('no_notes')
            }, 'notes'),
            jsx.jsx('div', {
              style: {
                minHeight: '20px', marginTop: '12px', fontSize: '13px',
                color: update.phase === 'failed' ? '#ff7b72'
                  : update.phase === 'installed' ? '#8bc53f' : '#ffb454'
              },
              children: status
            }, 'status'),
            jsx.jsx(Focusable, {
              'flow-children': 'row',
              style: { display: 'flex', justifyContent: 'flex-end', gap: '8px', marginTop: '12px' },
              children: buttons
            }, 'buttons')
          ]
        });
      }

      function UpdateModal() {
        return state.jsx.jsx('div', {
          style: {
            width: '100%', height: '100%', display: 'flex',
            alignItems: 'center', justifyContent: 'center'
          },
          children: state.jsx.jsx(UpdateBody, {})
        });
      }

      function render() {
        if (isOpen()) return true;
        if (!state.languageReady || !state.jsx || !state.react || !state.focusable ||
            !state.modal || !state.windowStore) return false;
        const owner = state.windowStore.ActiveWindowInstance &&
          state.windowStore.ActiveWindowInstance.BrowserWindow;
        if (!owner) return false;
        state.opening = true;
        Promise.resolve(state.modal(state.jsx.jsx(UpdateModal, {}), owner, {
          popupHeight: 540,
          popupWidth: 640
        })).then(function(handle) {
          state.opening = false;
          state.handle = handle;
        }).catch(function(error) {
          state.opening = false;
          bridge.log('update modal error: ' + error);
        });
        return true;
      }

      // React is taken from the imports of the module that defines Focusable,
      // so no other module is loaded early.
      function findComponents() {
        const req = bridge.req;
        const factories = req && req.m;
        if (!factories) return;
        for (const id of Object.keys(factories)) {
          var text = '';
          try { text = String(factories[id]); } catch (_) {}
          if (!bridge.hasAll(text, ['flow-children', 'focusClassName', 'focusWithinClassName', 'onOKButton'])) {
            continue;
          }
          var exports;
          try { exports = req(id); } catch (_) { continue; }
          var focusable = null;
          Object.keys(exports || {}).some(function(key) {
            var exp;
            try { exp = exports[key]; } catch (_) { return false; }
            const render = typeof exp === 'function'
              ? exp
              : exp && typeof exp.render === 'function' ? exp.render : null;
            if (render && bridge.hasAll(String(render), [
              'flow-children', 'focusClassName', 'focusWithinClassName', 'onOKButton'
            ])) {
              focusable = exp;
              return true;
            }
            return false;
          });
          if (!focusable) continue;
          const local = /\(0,([A-Za-z_$][\w$]*)\.useContext\)/.exec(text);
          const imported = local &&
            new RegExp('[,\\s]' + local[1].replace(/\$/g, '\\$') + '=[A-Za-z_$][\\w$]*\\((\\d+)\\)').exec(text);
          var react = null;
          try { react = imported && req(imported[1]); } catch (_) {}
          if (react && typeof react.useState === 'function' && typeof react.useEffect === 'function') {
            state.focusable = focusable;
            state.react = react;
            return;
          }
        }
      }

      function setUpdateState(update) {
        if (!update || typeof update.phase !== 'string') return false;
        state.update = update;
        notify();
        return true;
      }

      function openUpdateDialog() {
        if (!state.update) return false;
        tryReady();
        return render();
      }

      function tryReady() {
        if (!bridge.isTargetSteamUiContext()) return false;
        ensureLanguage();
        if (!bridge.req || !state.languageReady) return false;
        state.jsx = state.jsx || bridge.findJsx();
        state.modal = state.modal || bridge.findModal();
        state.windowStore = state.windowStore || bridge.findWindowStore();
        if (!state.react || !state.focusable) findComponents();
        return !!(state.jsx && state.react && state.focusable && state.modal && state.windowStore);
      }

      bridge.setUpdateState = setUpdateState;
      bridge.openUpdateDialog = openUpdateDialog;
      bridge.isUpdateDialogOpen = isOpen;
      return {
        tryReady: tryReady,
        setUpdateState: setUpdateState,
        openUpdateDialog: openUpdateDialog
      };
    });
  } catch (error) {
    try { console.log('[VaporForgeUI] update dialog install error: ' + error); } catch (_) {}
  }
})();
