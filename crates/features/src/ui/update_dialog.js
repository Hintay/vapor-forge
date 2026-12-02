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
        modal: null,
        windowStore: null,
        /** @type {UpdateState|null} */
        update: null,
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
        paint();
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

      function element(doc, tag, style, text) {
        const node = doc.createElement(tag);
        Object.assign(node.style, style);
        if (text != null) node.textContent = text;
        return node;
      }

      /** Markdown inline markup reduced to its text. */
      function plainInline(text) {
        return text
          .replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1')
          .replace(/`([^`]*)`/g, '$1')
          .replace(/(\*\*|__)(.*?)\1/g, '$2');
      }

      /** The release notes as text: headings, list items and paragraphs. */
      function appendNotes(doc, container, markdown) {
        String(markdown).replace(/\r\n/g, '\n').split('\n').forEach(function(line) {
          const heading = /^#{1,6}\s+(.*)$/.exec(line);
          const item = /^(\s*)[-*+]\s+(.*)$/.exec(line);
          if (heading) {
            container.appendChild(element(doc, 'div', {
              fontSize: '14px', fontWeight: '600', color: '#f2f2f2', margin: '10px 0 4px'
            }, plainInline(heading[1])));
          } else if (item) {
            const indent = 14 + Math.min(item[1].length, 8) * 6;
            const row = element(doc, 'div', {
              paddingLeft: indent + 'px', textIndent: '-12px', margin: '2px 0'
            }, '\u2022 ' + plainInline(item[2]));
            container.appendChild(row);
          } else if (line.trim()) {
            container.appendChild(element(doc, 'div', { margin: '2px 0' }, plainInline(line)));
          } else {
            container.appendChild(element(doc, 'div', { height: '6px' }));
          }
        });
      }

      // The dialog is painted into its root directly, so a state change
      // updates the open dialog in place.
      function paint() {
        const root = state.root;
        const update = state.update;
        if (!root || !update) return;
        const doc = root.ownerDocument;
        root.textContent = '';
        root.appendChild(element(doc, 'div', {
          fontSize: '22px', fontWeight: '600', marginBottom: '6px'
        }, translate('title')));
        root.appendChild(element(doc, 'div', {
          color: '#b8bdc3', fontSize: '14px', marginBottom: '14px'
        }, translate('versions', { current: update.current, version: update.version })));
        const notes = element(doc, 'div', {
          flex: '1 1 auto', minHeight: '120px', overflow: 'auto', wordBreak: 'break-word',
          padding: '12px 14px', backgroundColor: '#292d33', border: '1px solid #3d434b',
          borderRadius: '3px', color: '#d6d9dc', fontSize: '13px', lineHeight: '19px'
        });
        if (update.notes) appendNotes(doc, notes, update.notes);
        else notes.textContent = translate('no_notes');
        root.appendChild(notes);
        const status = statusFor(update);
        root.appendChild(element(doc, 'div', {
          minHeight: '20px', marginTop: '12px', fontSize: '13px',
          color: update.phase === 'failed' ? '#ff7b72'
            : update.phase === 'installed' ? '#8bc53f' : '#ffb454'
        }, status));
        const row = element(doc, 'div', {
          display: 'flex', justifyContent: 'flex-end', gap: '8px', marginTop: '12px'
        });
        buttonsFor(update).forEach(function(button) {
          const node = element(doc, 'button', {
            minWidth: '96px', height: '38px', padding: '0 16px', borderRadius: '3px',
            cursor: 'pointer', fontSize: '14px', color: '#fff',
            border: button.primary ? '0' : '1px solid #69727d',
            backgroundColor: button.primary ? '#1a9fff' : '#343941',
            fontWeight: button.primary ? '600' : '400'
          }, translate(button.label));
          node.type = 'button';
          node.addEventListener('click', button.run);
          row.appendChild(node);
        });
        root.appendChild(row);
      }

      function UpdateModal() {
        const jsx = state.jsx;
        return jsx.jsx('div', {
          style: {
            width: '100%', height: '100%', display: 'flex',
            alignItems: 'center', justifyContent: 'center'
          },
          children: jsx.jsx('div', {
            'data-vapor-update': '1',
            ref: function(node) {
              if (!node) return;
              state.root = node;
              paint();
            },
            style: {
              width: 'min(600px, calc(100vw - 48px))', height: 'calc(100vh - 48px)',
              maxHeight: '480px', display: 'flex', flexDirection: 'column',
              backgroundColor: '#202328', color: '#f2f2f2', boxSizing: 'border-box',
              padding: '24px', fontFamily: 'Motiva Sans, Arial, sans-serif',
              boxShadow: '0 12px 48px rgba(0, 0, 0, 0.6)'
            }
          })
        });
      }

      function render() {
        if (isOpen()) return true;
        if (!state.languageReady || !state.jsx || !state.modal || !state.windowStore) return false;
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

      function setUpdateState(update) {
        if (!update || typeof update.phase !== 'string') return false;
        state.update = update;
        paint();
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
        return !!(state.jsx && state.modal && state.windowStore);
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
