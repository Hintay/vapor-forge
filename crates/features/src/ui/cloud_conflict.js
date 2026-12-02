// @ts-check
(function() {
  try {
    const bridge = window.VaporForgeUIBridge;
    if (!bridge || typeof bridge.registerFeatureOnce !== 'function') return;

    /**
     * @typedef {Object} ConflictCandidate
     * @property {string} token
     * @property {number} revision
     * @property {string} machine_name
     * @property {number} created_at_ms
     * @property {number} file_count
     * @property {number} total_bytes
     * @property {string[]} file_names
     * @property {boolean} is_local
     */

    /**
     * @typedef {Object} ConflictDialog
     * @property {number} app_id
     * @property {string} cancel_token
     * @property {ConflictCandidate[]} candidates
     */

    bridge.registerFeatureOnce('cloud-conflict', function(bridge) {
      const state = {
        jsx: null,
        react: null,
        focusable: null,
        modal: null,
        windowStore: null,
        dialogs: {},
        /** Each open dialog's view setter, by app id. */
        views: {},
        waiting: {},
        handles: {},
        close: {},
        opening: {},
        epoch: {},
        promoted: {},
        nativeDialogs: {},
        acknowledging: {},
        observer: null,
        observerDocument: null,
        language: 'english',
        locale: 'en-US',
        languageReady: false,
        languagePromise: null,
        readyConfirmed: false
      };

      const localeByLanguage = {
        english: 'en-US',
        schinese: 'zh-CN',
        tchinese: 'zh-TW',
        japanese: 'ja-JP'
      };

      function finishLanguage(language) {
        if (language === 'sc_schinese') language = 'schinese';
        if (!localeByLanguage[language]) language = 'english';
        state.language = language;
        state.locale = localeByLanguage[language];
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
            bridge.log('cloud conflict language error: ' + error);
            finishLanguage('english');
          });
        } catch (error) {
          bridge.log('cloud conflict language error: ' + error);
          finishLanguage('english');
        }
      }

      function confirmReady() {
        if (state.readyConfirmed) return true;
        try {
          const apps = window.SteamClient && window.SteamClient.Apps;
          if (!apps || typeof apps.VaporForgeConfirmUIBridge !== 'function') return false;
          apps.VaporForgeConfirmUIBridge('cloud-conflict-ready');
          state.readyConfirmed = true;
          return true;
        } catch (error) {
          bridge.log('cloud conflict ready confirmation error: ' + error);
          return false;
        }
      }

      function translate(key, values) {
        const locales = bridge.resources.cloudConflictLocales || {};
        const english = locales.english || {};
        const messages = locales[state.language] || english;
        var message = messages[key] || english[key] || key;
        if (!values) return message;
        return message.replace(/\{([a-z_]+)\}/g, function(match, name) {
          return Object.prototype.hasOwnProperty.call(values, name) ? String(values[name]) : match;
        });
      }

      function formatNumber(value, options) {
        try { return new Intl.NumberFormat(state.locale, options).format(value); }
        catch (_) { return String(value); }
      }

      function formatCloudBytes(value) {
        var bytes = Number(value || 0);
        if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
        const units = ['B', 'KB', 'MB', 'GB'];
        var index = 0;
        while (bytes >= 1024 && index < units.length - 1) {
          bytes /= 1024;
          index++;
        }
        const digits = index && bytes < 10 ? 1 : 0;
        return formatNumber(bytes, {
          minimumFractionDigits: digits,
          maximumFractionDigits: digits
        }) + ' ' + units[index];
      }

      function formatFileCount(value) {
        const count = Math.max(0, Math.floor(Number(value) || 0));
        return translate(count === 1 ? 'file_count_one' : 'file_count_other', {
          count: formatNumber(count)
        });
      }

      function formatTime(value) {
        if (!(Number(value) > 0)) return translate('unknown_time');
        try { return new Date(Number(value)).toLocaleString(state.locale); }
        catch (_) { return translate('unknown_time'); }
      }

      function setCloudBusy(appId, busy, message) {
        const setView = state.views[String(appId)];
        if (typeof setView !== 'function') return;
        setView(function(view) {
          return Object.assign({}, view, { busy: busy, message: message || '' });
        });
      }

      function finishGameAction(appId, cancel, onComplete, onError) {
        try {
          window.SteamClient.Apps.GetGameActionForApp(String(appId), function(handle) {
            handle = Number(handle);
            if (!Number.isFinite(handle) || handle <= 0) {
              onError(translate('pending_launch_missing'));
              return;
            }
            try {
              restoreNativeCloudDialog(appId);
              if (cancel) window.SteamClient.Apps.CancelGameAction(handle);
              else window.SteamClient.Apps.ContinueGameAction(handle, 'IgnorePendingCloudSessions');
              delete state.nativeDialogs[String(appId)];
              onComplete();
            } catch (error) {
              detachNativeCloudDialog(appId);
              bridge.log('cloud game action error: ' + error);
              onError(translate(cancel ? 'launch_cancel_failed' : 'launch_continue_failed'));
            }
          });
        } catch (error) {
          bridge.log('cloud game action error: ' + error);
          onError(translate(cancel ? 'launch_cancel_failed' : 'launch_continue_failed'));
        }
      }

      function submitCloudChoice(dialog, token, cancel) {
        if (!token || state.waiting[token]) return;
        setCloudBusy(dialog.app_id, true, translate(cancel ? 'cancelling' : 'saving_selection'));
        state.waiting[token] = { appId: dialog.app_id };
        try {
          window.SteamClient.Apps.VaporForgeResolveCloudConflict(token);
        } catch (_) {
          delete state.waiting[token];
          setCloudBusy(dialog.app_id, false, translate(cancel ? 'cancel_failed' : 'submit_failed'));
        }
      }

      // Candidates and buttons are Steam's own focusable panels, so a
      // controller can reach them: activation covers both the mouse and the A
      // button, B cancels, and the highlighted panel carries the gpfocus class.
      const FOCUS_CSS =
        '[data-vapor-cloud-conflict] .vf-cloud-focus.gpfocus{outline:2px solid #fff;outline-offset:2px}';

      function CloudConflictModal(props) {
        return state.jsx.jsx('div', {
          style: {
            width: '100%', height: '100%', display: 'flex',
            alignItems: 'center', justifyContent: 'center'
          },
          children: state.jsx.jsx(CloudConflictBody, props)
        });
      }

      function CloudConflictBody(props) {
        const jsx = state.jsx;
        const React = state.react;
        const Focusable = state.focusable;
        /** @type {ConflictDialog} */
        const dialog = props.dialog;
        const appId = Number(dialog.app_id);
        const key = String(appId);
        state.close[key] = props.closeModal;
        const [view, setView] = React.useState({ selected: '', busy: false, message: '' });
        React.useEffect(function() {
          state.views[key] = setView;
          return function() {
            if (state.views[key] === setView) delete state.views[key];
          };
        }, [key]);
        const cancel = function() {
          if (!view.busy) submitCloudChoice(dialog, dialog.cancel_token, true);
        };
        const canContinue = !view.busy && !!view.selected;
        const rows = dialog.candidates.map(function(candidate) {
          const title = (candidate.machine_name || translate('unknown_device')) +
            (candidate.is_local ? translate('this_device_suffix') : '');
          const names = Array.isArray(candidate.file_names) && candidate.file_names.length
            ? candidate.file_names.join(state.language === 'english' ? ', ' : '、')
            : translate('no_files');
          const metadata = translate('metadata', {
            time: formatTime(candidate.created_at_ms),
            files: formatFileCount(candidate.file_count),
            size: formatCloudBytes(candidate.total_bytes)
          });
          const selected = view.selected === candidate.token;
          return jsx.jsxs(Focusable, {
            className: 'vf-cloud-focus',
            'data-cloud-token': candidate.token,
            onActivate: function() {
              if (!view.busy) setView({ selected: candidate.token, busy: false, message: '' });
            },
            style: {
              width: '100%', minHeight: '76px', padding: '12px 14px', textAlign: 'left',
              color: '#f2f2f2', backgroundColor: selected ? '#303b45' : '#292d33',
              border: '1px solid ' + (selected ? '#66c0f4' : '#4a515a'),
              borderRadius: '3px', cursor: view.busy ? 'default' : 'pointer', display: 'grid',
              gridTemplateColumns: '1fr auto', gap: '6px 14px', boxSizing: 'border-box'
            },
            children: [
              jsx.jsx('div', {
                style: { fontSize: '15px', fontWeight: '600' },
                children: title
              }, 'title'),
              jsx.jsx('div', {
                style: { color: '#b8bdc3', fontSize: '12px', textAlign: 'right' },
                children: translate('revision', { revision: formatNumber(candidate.revision) })
              }, 'revision'),
              jsx.jsx('div', {
                style: {
                  color: '#c7cbd0', fontSize: '12px', overflow: 'hidden',
                  textOverflow: 'ellipsis', whiteSpace: 'nowrap'
                },
                children: names
              }, 'names'),
              jsx.jsx('div', {
                style: { color: '#b8bdc3', fontSize: '12px', textAlign: 'right' },
                children: metadata
              }, 'metadata')
            ]
          }, candidate.token);
        });
        return jsx.jsxs(Focusable, {
          'data-vapor-cloud-conflict': key,
          'flow-children': 'column',
          onCancel: cancel,
          style: {
            width: 'min(760px, calc(100vw - 48px))', maxHeight: 'calc(100vh - 48px)',
            overflow: 'auto', backgroundColor: '#202328', color: '#f2f2f2',
            boxSizing: 'border-box', padding: '24px',
            fontFamily: 'Motiva Sans, Arial, sans-serif'
          },
          children: [
            jsx.jsx('style', { children: FOCUS_CSS }, 'css'),
            jsx.jsx('div', {
              style: { fontSize: '22px', fontWeight: '600', marginBottom: '8px' },
              children: translate('title')
            }, 'title'),
            jsx.jsx('div', {
              style: {
                color: '#b8bdc3', fontSize: '14px', lineHeight: '20px',
                marginBottom: '18px'
              },
              children: translate('description')
            }, 'description'),
            jsx.jsx(Focusable, {
              'flow-children': 'column',
              style: { display: 'grid', gap: '8px' },
              children: rows
            }, 'rows'),
            jsx.jsx('div', {
              'data-cloud-status': '1',
              style: {
                minHeight: '20px', marginTop: '12px', color: '#ffb454', fontSize: '13px'
              },
              children: view.message
            }, 'status'),
            jsx.jsxs(Focusable, {
              'flow-children': 'row',
              style: { display: 'flex', justifyContent: 'flex-end', gap: '8px', marginTop: '12px' },
              children: [
                jsx.jsx(Focusable, {
                  className: 'vf-cloud-focus',
                  onActivate: cancel,
                  style: {
                    minWidth: '96px', height: '38px', border: '1px solid #69727d',
                    borderRadius: '3px', backgroundColor: '#343941', color: '#fff',
                    cursor: view.busy ? 'default' : 'pointer', fontSize: '14px',
                    display: 'flex', alignItems: 'center', justifyContent: 'center',
                    boxSizing: 'border-box', opacity: view.busy ? '0.45' : '1'
                  },
                  children: translate('cancel')
                }, 'cancel'),
                jsx.jsx(Focusable, {
                  className: 'vf-cloud-focus',
                  'data-action': 'continue',
                  'aria-disabled': canContinue ? 'false' : 'true',
                  onActivate: function() {
                    if (canContinue) submitCloudChoice(dialog, view.selected, false);
                  },
                  style: {
                    minWidth: '112px', height: '38px', border: '0', borderRadius: '3px',
                    backgroundColor: '#1a9fff', color: '#fff',
                    cursor: canContinue ? 'pointer' : 'default',
                    opacity: canContinue ? '1' : '0.45', fontSize: '14px', fontWeight: '600',
                    display: 'flex', alignItems: 'center', justifyContent: 'center',
                    boxSizing: 'border-box'
                  },
                  children: translate('continue')
                }, 'continue')
              ]
            }, 'buttons')
          ]
        });
      }

      function closeCloudConflict(appId) {
        const key = String(appId);
        const close = state.close[key];
        const handle = state.handles[key];
        state.epoch[key] = Number(state.epoch[key] || 0) + 1;
        delete state.close[key];
        delete state.handles[key];
        delete state.opening[key];
        try {
          if (typeof close === 'function') close();
          else if (handle && typeof handle.Close === 'function') handle.Close();
        } catch (_) {}
      }

      function renderCloudConflict(appId) {
        const key = String(appId);
        const dialog = state.dialogs[key];
        if (!dialog || !Array.isArray(dialog.candidates) || dialog.candidates.length < 2) {
          return false;
        }
        if (state.handles[key] || state.opening[key]) return true;
        if (!state.languageReady || !state.jsx || !state.react || !state.focusable ||
            !state.modal || !state.windowStore) return false;
        const owner = state.windowStore.ActiveWindowInstance &&
          state.windowStore.ActiveWindowInstance.BrowserWindow;
        if (!owner) return false;
        const epoch = Number(state.epoch[key] || 0) + 1;
        state.epoch[key] = epoch;
        state.opening[key] = true;
        const element = state.jsx.jsx(CloudConflictModal, { dialog: dialog });
        Promise.resolve(state.modal(element, owner, {
          popupHeight: 560,
          popupWidth: 740
        })).then(function(handle) {
          if (state.epoch[key] !== epoch) {
            if (handle && typeof handle.Close === 'function') handle.Close();
            return;
          }
          state.opening[key] = false;
          if (state.dialogs[key] === dialog) {
            state.handles[key] = handle;
            ensureCloudObserver();
          } else if (handle && typeof handle.Close === 'function') {
            handle.Close();
          }
        }).catch(function(error) {
          state.opening[key] = false;
          bridge.log('cloud modal error: ' + error);
        });
        return true;
      }

      function ensureCloudObserver() {
        const owner = state.windowStore && state.windowStore.ActiveWindowInstance &&
          state.windowStore.ActiveWindowInstance.BrowserWindow;
        const targetDocument = owner && owner.document;
        const Observer = owner && owner.MutationObserver;
        if (!targetDocument || typeof Observer !== 'function') return;
        if (state.observer && state.observerDocument === targetDocument) return;
        if (state.observer) state.observer.disconnect();
        state.observerDocument = targetDocument;
        state.observer = new Observer(function() {
          Object.keys(state.dialogs).forEach(function(key) {
            promoteCloudDialog(key, targetDocument);
          });
        });
        state.observer.observe(targetDocument.documentElement, {
          subtree: true,
          childList: true,
          attributes: true,
          attributeFilter: ['class']
        });
      }

      function stopCloudObserverIfIdle() {
        if (!state.observer || Object.keys(state.dialogs).length) return;
        state.observer.disconnect();
        state.observer = null;
        state.observerDocument = null;
      }

      function promoteCloudDialog(key, targetDocument) {
        if (state.promoted[key]) return;
        const roots = targetDocument.querySelectorAll(
          '[data-vapor-cloud-conflict="' + key + '"]'
        );
        const root = roots.length && roots[roots.length - 1];
        const customOverlay = root && root.closest('.ModalOverlayContent');
        if (!customOverlay || !customOverlay.classList.contains('inactive')) return;
        const activeOverlay = Array.from(
          targetDocument.querySelectorAll('.ModalOverlayContent.active')
        ).find(function(overlay) { return !overlay.contains(root); });
        const customDialog = customOverlay.closest('dialog');
        const activeDialog = activeOverlay && activeOverlay.closest('dialog');
        const parent = activeDialog && activeDialog.parentNode;
        if (!activeDialog || !customDialog || !parent) return;
        state.promoted[key] = true;
        try {
          state.nativeDialogs[key] = {
            dialog: activeDialog,
            parent: parent,
            nextSibling: activeDialog.nextSibling,
            display: activeDialog.style.display,
            visibility: activeDialog.style.visibility,
            pointerEvents: activeDialog.style.pointerEvents,
            inert: activeDialog.inert,
            activeOverlay: activeOverlay,
            customOverlay: customOverlay,
            customDialog: customDialog
          };
          activeDialog.close();
          activeDialog.remove();
          activeOverlay.classList.remove('active');
          activeOverlay.classList.add('inactive');
          customOverlay.classList.remove('inactive');
          customOverlay.classList.add('active');
          customDialog.showModal();
        } catch (error) {
          delete state.promoted[key];
          restoreNativeCloudDialog(Number(key));
          delete state.nativeDialogs[key];
          activeOverlay.classList.remove('inactive');
          activeOverlay.classList.add('active');
          customOverlay.classList.remove('active');
          customOverlay.classList.add('inactive');
          try { if (customDialog.open) customDialog.close(); } catch (_) {}
          bridge.log('cloud modal promotion error: ' + error);
        }
      }

      function restoreNativeCloudDialog(appId) {
        const record = state.nativeDialogs[String(appId)];
        if (!record) return;
        if (!record.dialog.isConnected) {
          const before = record.nextSibling && record.nextSibling.parentNode === record.parent
            ? record.nextSibling
            : null;
          record.parent.insertBefore(record.dialog, before);
        }
        record.dialog.style.display = record.display;
        record.dialog.style.visibility = record.visibility;
        record.dialog.style.pointerEvents = record.pointerEvents;
        record.dialog.inert = record.inert;
      }

      function detachNativeCloudDialog(appId) {
        const record = state.nativeDialogs[String(appId)];
        if (!record || !record.dialog.isConnected) return;
        try { if (record.dialog.open) record.dialog.close(); } catch (_) {}
        record.dialog.remove();
      }

      function showCloudConflict(dialog) {
        if (!dialog || !Number.isFinite(Number(dialog.app_id))) return false;
        const appId = Number(dialog.app_id);
        const current = state.dialogs[String(appId)];
        if (current && current.cancel_token !== dialog.cancel_token) {
          restoreNativeCloudDialog(appId);
          delete state.nativeDialogs[String(appId)];
          closeCloudConflict(appId);
          delete state.promoted[String(appId)];
        }
        state.dialogs[String(appId)] = dialog;
        ensureCloudObserver();
        tryReady();
        return renderCloudConflict(appId);
      }

      function ackCloudConflict(ack) {
        if (!ack || !ack.token) return false;
        if (state.acknowledging[ack.token]) return true;
        const waiting = state.waiting[ack.token] || { appId: Number(ack.app_id) };
        delete state.waiting[ack.token];
        const retry = function() {
          try {
            window.SteamClient.Apps.VaporForgeRetryCloudConflict(ack.token);
            return true;
          } catch (_) {
            return false;
          }
        };
        const receipt = function() {
          delete state.acknowledging[ack.token];
          try {
            window.SteamClient.Apps.VaporForgeConfirmCloudConflict(ack.token);
            return true;
          } catch (_) {
            retry();
            return false;
          }
        };
        if (!ack.accepted) {
          const key = ack.error === 'stale_choice' ? 'choice_stale' : 'selection_save_failed';
          setCloudBusy(waiting.appId, false, translate(key));
          return receipt();
        }
        state.acknowledging[ack.token] = true;
        const finish = function() {
          closeCloudConflict(waiting.appId);
          delete state.dialogs[String(waiting.appId)];
          delete state.promoted[String(waiting.appId)];
          stopCloudObserverIfIdle();
          receipt();
        };
        const fail = function(message) {
          delete state.acknowledging[ack.token];
          try { setCloudBusy(waiting.appId, false, message); }
          finally { retry(); }
        };
        if (ack.cancel_launch) finishGameAction(ack.app_id, true, finish, fail);
        else if (ack.resume_launch) finishGameAction(ack.app_id, false, finish, fail);
        else finish();
        return true;
      }

      function tryReady() {
        if (!bridge.isTargetSteamUiContext()) return false;
        ensureLanguage();
        if (!bridge.req || !state.languageReady) return false;
        state.jsx = state.jsx || bridge.findJsx();
        state.modal = state.modal || bridge.findModal();
        state.windowStore = state.windowStore || bridge.findWindowStore();
        if (!state.react || !state.focusable) {
          const components = bridge.findFocusableComponents();
          if (components) {
            state.react = components.react;
            state.focusable = components.focusable;
          }
        }
        if (state.jsx && state.react && state.focusable && state.modal && state.windowStore) {
          if (!confirmReady()) return false;
          Object.keys(state.dialogs).forEach(function(appId) {
            if (!state.handles[appId] && !state.opening[appId]) {
              renderCloudConflict(Number(appId));
            }
          });
          return true;
        }
        return false;
      }

      bridge.showCloudConflict = showCloudConflict;
      bridge.ackCloudConflict = ackCloudConflict;
      return {
        tryReady: tryReady,
        showCloudConflict: showCloudConflict,
        ackCloudConflict: ackCloudConflict
      };
    });
  } catch (error) {
    try { console.log('[VaporForgeUI] cloud conflict install error: ' + error); } catch (_) {}
  }
})();
