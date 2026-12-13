/**
 * Clash IP Checker - Alpine.js Application
 */

function app() {
    return {
        // State
        yamlContent: '',
        config: {
            // 核心配置
            fast_mode: true,
            execution_mode: 'parallel',
            concurrency: 8,
            mihomo_path: '',
            clash_api_url: 'http://127.0.0.1:9097',
            clash_api_secret: '',
            // 可选配置
            source: 'xbuding',
            fallback: true,
            output_suffix: '_checked',
            selector_name: 'GLOBAL',
            headless: true,
            // 跳过关键词 (逗号分隔字符串)
            skip_keywords_str: '剩余,重置,到期,有效期,官网,网址,更新,公告,建议,续费,套餐'
        },
        isRunning: false,
        isStarting: false,
        taskId: null,
        clientRevision: 0,
        resultFilter: 'all',
        lowRiskThreshold: 35,
        riskFilterMax: '',
        riskSort: 'original',
        recheckingNodeId: null,
        runtimeInfo: null,
        runtimeReady: false,
        runtimeNeedsRestart: false,
        ipx: null,
        ipxRequest: null,
        showProgress: false,
        progress: 0,
        total: 0,
        currentNode: '',
        nodes: [],
        selected: [],
        error: '',

        // Edit state
        editingId: null,
        editValue: '',

        // Export state
        exportedYaml: '',
        exportFilename: '',
        exportUrl: '',
        exportKind: 'yaml',
        exportPurpose: 'original',
        exportCopied: false,
        exportProfileName: '节点检测结果',
        exportThreshold: 20,
        exportAppliedThreshold: null,
        exportRevision: 0,
        isExporting: false,
        exportError: '',

        // CodeMirror editor instance
        editor: null,
        exportEditor: null,
        eventSource: null,  // SSE connection reference

        // Initialize CodeMirror (only once)
        init() {
            // Prevent double initialization
            if (this.editor) return;

            const container = document.getElementById('yaml-editor');
            if (!container || container.querySelector('.CodeMirror')) return;

            this.editor = CodeMirror(container, {
                mode: 'yaml',
                theme: 'material-darker',
                lineNumbers: true,
                lineWrapping: false,
                placeholder: 'proxies:\n  - name: HK 01\n    type: ss\n    server: example.com\n    ...'
            });

            // Sync editor content to yamlContent and scroll to top after paste
            this.editor.on('change', (cm, change) => {
                this.yamlContent = this.editor.getValue();
                // Scroll to first line after paste operation (delay to ensure it happens after render)
                if (change.origin === 'paste' || change.origin === 'setValue') {
                    setTimeout(() => {
                        cm.scrollTo(0, 0);
                        cm.setCursor(0, 0);
                    }, 10);
                }
            });

            // Cleanup SSE on page unload to prevent connection leaks
            window.addEventListener('beforeunload', () => {
                if (this.eventSource) {
                    this.eventSource.close();
                    this.eventSource = null;
                }
            });
            this.restoreResults();
            this.loadRuntimeInfo();
        },

        async loadRuntimeInfo() {
            try {
                const response = await fetch('/health');
                if (!response.ok) return;
                this.runtimeInfo = await response.json();
                this.runtimeNeedsRestart = this.runtimeInfo.revision !== '20261213-routed-dns';
                this.runtimeReady = true;
            } catch (error) { console.error('Could not read runtime settings', error); }
        },

        get timeoutDescription() {
            const request = this.config.fast_mode ? (this.runtimeInfo?.request_timeout ?? 20) : (this.runtimeInfo?.browser_attempt_timeout ?? 40);
            const node = this.config.fast_mode ? (this.runtimeInfo?.node_timeout ?? 60) : (this.runtimeInfo?.browser_node_timeout ?? 90);
            const attempts = this.runtimeInfo?.request_attempts ?? 2;
            const delay = this.runtimeInfo?.retry_delay ?? 2;
            return `所有节点统一规则：超时、连接中断或临时服务器错误时，间隔${delay}秒原样重试，最多${attempts}次；单次${request}秒，节点总上限${node}秒。` + (this.runtimeNeedsRestart ? '新规则重启后生效。' : '');
        },

        resultGroup(node) {
            if (this.recheckingNodeId === node.id || node.status === 'checking') return 'checking';
            if (node.status === 'pending') return 'pending';
            if (node.error || ['failed', 'timeout'].includes(node.source) || String(node.status || '').startsWith('❌')) return 'failed';
            const raw = node.score ?? node.risk;
            if (typeof raw === 'boolean' || raw == null || String(raw).trim() === '') return 'failed';
            const value = String(raw).trim().replace(/%$/, '').trim();
            if (!/^[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?$/i.test(value)) return 'failed';
            const score = Number(value);
            return Number.isFinite(score) && score >= 0 && score <= 100 && this.ipVersion(node.ip) ? 'success' : 'failed';
        },

        get statistics() {
            const result = {total: this.nodes.length, success: 0, failed: 0, pending: 0, checking: 0};
            this.nodes.forEach(node => result[this.resultGroup(node)]++);
            result.completed = result.success + result.failed;
            result.successRate = result.completed ? (result.success * 100 / result.completed).toFixed(1) + '%' : '—';
            result.lowRisk = this.nodes.filter(node => this.isLowRisk(node)).length;
            return result;
        },

        isLowRisk(node) {
            const score = this.riskValue(node);
            return score !== null && score < this.lowRiskThreshold;
        },

        riskValue(node) {
            return this.resultGroup(node) === 'success' ? Number(String(node.score ?? node.risk).trim().replace(/%$/, '').trim()) : null;
        },

        get riskFilterValue() {
            const raw = String(this.riskFilterMax ?? '').trim();
            if (!raw) return null;
            const value = Number(raw);
            return Number.isFinite(value) && value >= 0 && value <= 100 ? value : NaN;
        },

        get riskFilterInvalid() {
            return Number.isNaN(this.riskFilterValue);
        },

        get filteredNodes() {
            let rows = this.nodes.filter(node => this.resultFilter === 'all' || (this.resultFilter === 'lowRisk' ? this.isLowRisk(node) : this.resultGroup(node) === this.resultFilter));
            const maximum = this.riskFilterValue;
            if (maximum !== null) rows = rows.filter(node => {
                const score = this.riskValue(node);
                return score !== null && score < maximum;
            });
            if (this.riskSort === 'asc' || this.riskSort === 'desc') {
                const direction = this.riskSort === 'asc' ? 1 : -1;
                rows = rows.map((node, index) => ({node, index, score: this.riskValue(node)})).sort((a, b) => {
                    if (a.score === null && b.score === null) return a.index - b.index;
                    if (a.score === null) return 1;
                    if (b.score === null) return -1;
                    return direction * (a.score - b.score) || a.index - b.index;
                }).map(row => row.node);
            }
            return rows;
        },

        get allVisibleSelected() {
            return this.filteredNodes.length > 0 && this.filteredNodes.every(node => this.selected.some(id => Number(id) === node.id));
        },

        selectOnlyVisible() {
            this.selected = this.filteredNodes.map(node => node.id);
        },

        resetResults() {
            this.closeIpx();
            this.clientRevision++;
            if (this.eventSource) this.eventSource.close();
            this.eventSource = null;
            this.taskId = null;
            this.nodes = [];
            this.selected = [];
            this.progress = 0;
            this.total = 0;
            this.currentNode = '';
            this.resultFilter = 'all';
            this.riskFilterMax = '';
            this.riskSort = 'original';
            this.showProgress = false;
            this.isRunning = false;
            this.isRechecking = false;
            this.recheckingNodeId = null;
            this.editingId = null;
            this.editValue = '';
            this.error = '';
            this.exportedYaml = '';
            this.exportFilename = '';
            this.exportUrl = '';
            this.exportKind = 'yaml';
            this.exportPurpose = 'original';
            this.exportCopied = false;
            this.exportRevision++;
            this.exportAppliedThreshold = null;
            this.isExporting = false;
            this.exportError = '';
            if (this.exportEditor) this.exportEditor.setValue('');
            if (this.$refs?.exportModal?.open) this.$refs.exportModal.close();
        },

        get fallbackDescription() {
            const primary = this.config.source === 'ippure' ? 'IPPure' : 'XBuding';
            const secondary = this.config.source === 'ippure' ? 'XBuding' : 'IPPure';
            return this.config.fallback
                ? `所有节点同时查询 ${primary} 和 ${secondary}；优先采用 ${primary}，它失败时才采用 ${secondary}。两家分数不合并；统一数据源对比时请关闭备用。`
                : `当前只查询 ${primary}；勾选后会同时查询 ${secondary} 作备用。`;
        },

        async restoreResults() {
            const revision = this.clientRevision;
            try {
                const response = await fetch('/api/nodes');
                if (!response.ok) return;
                const data = await response.json();
                if (!data.nodes?.length || this.isRunning || this.isStarting || revision !== this.clientRevision) return;
                this.nodes = data.nodes;
                this.selected = this.nodes.map(node => node.id);
                this.taskId = data.task_id || null;
                this.total = this.nodes.length;
                this.progress = this.statistics.completed;
                this.showProgress = true;
                this.isRunning = !!data.is_running;
                if (data.policy) Object.assign(this.config, data.policy);
                if (data.node_concurrency) this.config.concurrency = data.node_concurrency;
                const record = this.nodes.find(node => Object.keys(node.source_details || {}).length);
                if (record && !data.policy) {
                    const sources = Object.keys(record.source_details);
                    if (sources[0] === 'xbuding' || sources[0] === 'ippure') this.config.source = sources[0];
                    this.config.fallback = sources.length > 1;
                }
                if (this.isRunning) this.connectSSE();
            } catch (error) {
                console.error('Could not restore previous results', error);
            }
        },

        ipVersion(ip) {
            const value = String(ip || '');
            if (value.includes(':')) {
                try { new URL(`http://[${value}]/`); return 'IPv6'; } catch (error) { return ''; }
            }
            return /^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(value) && value.split('.').every(part => Number(part) <= 255) ? 'IPv4' : '';
        },

        nodeErrorSummary(node) {
            const message = String(node.error || '');
            if (/dns|解析/i.test(message)) return 'DNS 解析失败 · 展开详情';
            if (/deadline exceeded|timeout|超时/i.test(message)) return '连接或请求超时，未取得评分 · 展开详情';
            if (/cloudflare|人机验证/i.test(message)) return '检测网站要求人机验证 · 展开详情';
            if (/IPv6/.test(message)) return '该出口未取得有效 IPv4 评分 · 展开详情';
            if (/curl 35|连接被中断|SSL_ERROR_SYSCALL/i.test(message)) return 'TLS/连接被中断，未取得评分 · 展开详情';
            return '未取得评分 · 展开详情';
        },

        isRechecking: false,  // Exclusive lock for recheck

        // Methods
        async startCheck() {
            if (!this.runtimeReady || this.runtimeNeedsRestart) {
                this.error = '请先重启检测工具，加载统一检测规则后再开始';
                return;
            }
            if (this.isRunning || this.isStarting || this.isRechecking) return;
            if (this.config.execution_mode === 'serial' && !String(this.config.clash_api_secret || '').trim()) {
                this.error = '兼容串行必须填写 Clash API 密钥，请在 Clash「设置 → 外部控制」查看';
                return;
            }
            this.resetResults();
            this.isStarting = true;
            try {
                const validateRes = await fetch('/api/validate', {
                    method: 'POST', headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({yaml_content: this.yamlContent})
                });
                const validateData = await validateRes.json();
                if (!validateData.valid) {
                    this.error = validateData.error;
                    return;
                }
                const startRes = await fetch('/api/start', {
                    method: 'POST', headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({yaml_content: this.yamlContent, config: this.config})
                });
                if (!startRes.ok) {
                    const data = await startRes.json();
                    this.error = data.detail || '检测未能开始';
                    return;
                }
                const startData = await startRes.json();
                this.taskId = startData.task_id;
                this.total = startData.total;
                this.isRunning = true;
                this.showProgress = true;
                const nodesRes = await fetch('/api/nodes');
                const nodesData = await nodesRes.json();
                if (nodesData.task_id && nodesData.task_id !== this.taskId) {
                    this.isRunning = false;
                    this.error = '检测轮次已更换，请刷新结果';
                    return;
                }
                this.nodes = nodesData.nodes || [];
                this.selected = this.nodes.map(node => node.id);
                this.connectSSE();
            } catch (error) {
                this.error = `请求失败: ${error.message}`;
                this.isRunning = false;
            } finally {
                this.isStarting = false;
            }
        },

        connectSSE() {
            // Close existing connection if any
            if (this.eventSource) {
                this.eventSource.close();
            }

            const revision = this.clientRevision;
            const url = '/api/progress' + (this.taskId ? '?task_id=' + encodeURIComponent(this.taskId) : '');
            const source = new EventSource(url);
            this.eventSource = source;

            source.onmessage = (event) => {
                if (source !== this.eventSource || revision !== this.clientRevision) return;
                const data = JSON.parse(event.data);
                if (data.task_id && this.taskId && data.task_id !== this.taskId) return;

                if (data.type === 'progress' || data.type === 'node_start') {
                    if (data.progress != null) this.progress = data.progress;
                    this.currentNode = data.node?.original_name || '';
                    if (data.node) {
                        const idx = this.nodes.findIndex(n => n.id === data.node.id);
                        if (idx !== -1) {
                            this.nodes[idx] = data.node;
                        } else {
                            this.nodes.push(data.node);
                            this.selected.push(data.node.id);
                        }
                    }
                } else if (data.type === 'update') {
                    // Handle single node update
                    const idx = this.nodes.findIndex(n => n.id === data.node.id);
                    if (idx !== -1) {
                        this.nodes.splice(idx, 1, data.node);
                    }
                } else if (data.type === 'complete') {
                    this.isRunning = false;
                    this.currentNode = '';
                    this.nodes.forEach(node => { if (node.status === 'checking') node.status = 'pending'; });
                    this.progress = this.statistics.completed;
                    this.eventSource.close();
                    this.eventSource = null;
                } else if (data.type === 'stopped') {
                    this.isRunning = false;
                    this.currentNode = '已停止';
                    this.nodes.forEach(node => { if (node.status === 'checking') node.status = 'pending'; });
                    this.eventSource.close();
                    this.eventSource = null;
                } else if (data.type === 'error') {
                    this.error = data.error;
                    if (data.node) {
                        const index = this.nodes.findIndex(node => node.id === data.node.id);
                        if (index !== -1) this.nodes.splice(index, 1, data.node);
                    }
                    if (data.progress != null) this.progress = data.progress;
                    console.error('Node error:', data);
                }
            };

            source.onerror = () => {
                if (source !== this.eventSource || revision !== this.clientRevision) return;
                if (source.readyState === 2) this.isRunning = false;
                if (!this.isRunning && this.eventSource) {
                    this.eventSource.close();
                    this.eventSource = null;
                }
            };
        },

        async recheckNode(node) {
            if (!this.runtimeReady || this.runtimeNeedsRestart) {
                this.error = '请先重启检测工具，当前后台尚未加载统一检测规则';
                return;
            }
            if (this.isRunning || this.isRechecking) return;
            if (this.config.execution_mode === 'serial' && !String(this.config.clash_api_secret || '').trim()) {
                this.error = '兼容串行必须填写 Clash API 密钥，请在 Clash「设置 → 外部控制」查看';
                return;
            }

            this.isRechecking = true;
            this.recheckingNodeId = node.id;
            const originalName = node.name;
            node.name = "⏳ 检测中..."; // Visual feedback

            try {
                const res = await fetch(`/api/nodes/${node.id}/recheck`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        config: this.config
                    })
                });

                if (!res.ok) {
                    const data = await res.json();
                    const errMsg = typeof data.detail === 'object' ? JSON.stringify(data.detail) : (data.detail || '重测失败');
                    alert(errMsg);
                    // Revert name on failure if not updated via SSE/Response
                    const idx = this.nodes.findIndex(n => n.id === node.id);
                    if (idx !== -1) this.nodes[idx].name = originalName;
                } else {
                    const data = await res.json();
                    const idx = this.nodes.findIndex(n => n.id === data.node.id);
                    if (idx !== -1) {
                        this.nodes.splice(idx, 1, data.node);
                    }
                }

            } catch (e) {
                alert('请求失败: ' + e);
                const idx = this.nodes.findIndex(n => n.id === node.id);
                if (idx !== -1) this.nodes[idx].name = originalName;
            } finally {
                this.isRechecking = false;
                this.recheckingNodeId = null;
            }
        },

        async stopCheck() {
            try {
                await fetch('/api/stop', { method: 'POST' });
                this.isRunning = false;
                this.nodes.forEach(node => { if (node.status === 'checking') node.status = 'pending'; });
            } catch (e) {
                console.error('Stop failed:', e);
            }
        },

        // Selection
        selectAll() {
            this.selected = this.nodes.map(n => n.id);
        },

        selectNone() {
            this.selected = [];
        },

        toggleAll(e) {
            const ids = new Set(this.selected.map(Number));
            this.filteredNodes.forEach(node => {
                if (e.target.checked) ids.add(node.id); else ids.delete(node.id);
            });
            this.selected = Array.from(ids);
        },

        // Edit
        startEdit(node) {
            this.editingId = node.id;
            this.editValue = node.name;
            this.$nextTick(() => {
                const input = document.querySelector('.inline-edit');
                if (input) input.focus();
            });
        },

        async saveEdit(node) {
            if (this.editValue.trim() && this.editValue !== node.name) {
                try {
                    await fetch(`/api/nodes/${node.id}`, {
                        method: 'PUT',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ name: this.editValue })
                    });
                    node.name = this.editValue;
                } catch (e) {
                    console.error('Save failed:', e);
                }
            }
            this.editingId = null;
        },

        cancelEdit() {
            this.editingId = null;
        },

        // Delete
        async deleteNode(node) {
            if (!confirm(`确定删除节点 "${node.original_name}"?`)) return;

            try {
                await fetch(`/api/nodes/${node.id}`, { method: 'DELETE' });
                this.nodes = this.nodes.filter(n => n.id !== node.id);
                this.selected = this.selected.filter(id => id !== node.id);
            } catch (e) {
                console.error('Delete failed:', e);
            }
        },

        // Risk color class based on percentage (Matches Python get_emoji logic)
        getRiskClass(risk) {
            if (!risk || risk === '❓' || risk === 'N/A') return '';
            const num = Number(String(risk ?? '').trim().replace(/%$/, '').trim());
            if (risk == null || String(risk).trim() === '' || !Number.isFinite(num) || num < 0 || num > 100) return '';

            if (num <= 10) return 'risk-white';
            if (num <= 30) return 'risk-green';
            if (num <= 50) return 'risk-yellow';
            if (num <= 70) return 'risk-orange';
            if (num <= 90) return 'risk-red';
            return 'risk-black';
        },

        closeIpx() {
            this.ipxRequest?.abort();
            this.ipxRequest = null;
            this.ipx = null;
            if (this.$refs?.ipxModal?.open) this.$refs.ipxModal.close();
        },

        async reviewIpx(node) {
            const ip = node.ip;
            if (this.ipVersion(ip) !== 'IPv4') return;
            this.ipxRequest?.abort();
            const controller = new AbortController();
            this.ipxRequest = controller;
            this.ipx = {ip, loading: true};
            if (!this.$refs.ipxModal.open) this.$refs.ipxModal.showModal();
            const timer = setTimeout(() => controller.abort(), 15000);
            try {
                const response = await fetch('https://ipx.al/api/report/' + ip, {
                    signal: controller.signal, credentials: 'omit', referrerPolicy: 'no-referrer'
                });
                if (!response.ok) throw new Error('IPX 返回 HTTP ' + response.status);
                const data = await response.json();
                if (this.ipxRequest !== controller) return;
                this.ipx = this.parseIpx(data, ip);
            } catch (error) {
                if (this.ipxRequest === controller) {
                    this.ipx = {ip, error: error.name === 'AbortError' ? 'IPX 查询超时' : error.message};
                }
            } finally {
                clearTimeout(timer);
                if (this.ipxRequest === controller) this.ipxRequest = null;
            }
        },

        parseIpx(data, ip) {
            if (data?.ip !== ip) throw new Error('IPX 报告与节点出口不一致');
            const h = data.health;
            const valid = v => Number.isFinite(v) && v >= 0 && v <= 100;
            if (!valid(h?.score)) throw new Error('IPX 未提供有效的健康分');
            const types = {isp:'家宽', mobile:'移动', edu:'教育网', business:'企业', hosting:'机房', pseudo:'疑似伪家宽'};
            const native = {native:'原生', broadcast:'广播'};
            const human = data.network?.humanPct;
            const items = Array.isArray(h.items) ? h.items : [];
            return {
                ip, score: h.score, grade: h.grade || '', ceiling: valid(h.ceiling) ? h.ceiling : '—',
                location: [data.location?.country, data.location?.city, data.asn && 'AS' + data.asn, data.org].filter(Boolean).join(' · '),
                type: types[data.type?.verdict || h.ipType] || '未知', native: native[data.native?.verdict] || '未知',
                human: valid(human) ? human + '%' : '暂无数据', lowCoverage: h.coverage?.low === true,
                items: items.filter(item => typeof item?.label === 'string').map(item => item.label +
                    (Number.isFinite(item.pts) && item.pts ? '（扣 ' + Math.abs(item.pts) + ' 分）' : ''))
            };
        },

        // Export
        get exportDisplayName() {
            let name = String(this.exportProfileName || '').replace(/[\x00-\x1f<>:"/\\|?*]/g, '_').replace(/^[ .]+|[ .]+$/g, '').slice(0, 80).replace(/\.(?:ya?ml|js)$/i, '').replace(/^[ .]+|[ .]+$/g, '');
            if (!name) return '节点检测结果';
            return /^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i.test(name) ? '配置-' + name : name;
        },

        get downloadFilename() {
            return this.exportDisplayName + (this.exportKind === 'script' ? '-离线扩展.js' : '.yaml');
        },

        get groupThreshold() {
            if (this.exportThreshold === null || String(this.exportThreshold).trim() === '') return null;
            const value = Number(this.exportThreshold);
            return Number.isFinite(value) && value >= 0 && value <= 100 ? value : null;
        },

        get exportReady() {
            return !this.isExporting && !this.exportError && this.groupThreshold !== null && this.exportAppliedThreshold === this.groupThreshold && !!this.exportedYaml;
        },

        get applyingToOriginal() { return this.exportKind === 'yaml' && this.exportPurpose === 'original'; },
        applyToOriginal() { this.exportPurpose = 'original'; return this.generateExport('yaml', true); },
        exportYaml() { this.exportPurpose = 'snapshot'; return this.generateExport('yaml', true); },
        exportScript() { this.exportPurpose = 'snapshot'; return this.generateExport('script', true); },
        refreshExport() { return this.generateExport(this.exportKind); },

        async generateExport(kind, open = false) {
            if (!this.runtimeReady || this.runtimeNeedsRestart) {
                this.error = '请先重启检测工具，加载新的分组导出规则';
                return;
            }
            if (!this.selected.length) { this.error = '请先选择要导出的节点'; return; }
            const threshold = this.groupThreshold;
            const revision = ++this.exportRevision;
            this.exportError = '';
            this.exportCopied = false;
            this.isExporting = false;
            this.exportAppliedThreshold = null;
            if (threshold === null) { this.exportError = '分组阈值必须是 0～100 之间的数字'; return; }
            this.exportKind = kind;
            this.isExporting = true;
            if (open) this.$refs.exportModal.showModal();
            const controller = new AbortController();
            const timer = setTimeout(() => controller.abort(), 20000);
            try {
                const response = await fetch(kind === 'script' ? '/api/export-script' : '/api/export', {
                    method: 'POST', headers: {'Content-Type': 'application/json'}, signal: controller.signal,
                    body: JSON.stringify({node_ids: this.selected, profile_name: this.exportDisplayName,
                        risk_threshold: threshold, preserve_unselected: this.applyingToOriginal})
                });
                const data = await response.json();
                if (revision !== this.exportRevision || threshold !== this.groupThreshold) return;
                if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : '导出失败');
                this.exportedYaml = kind === 'script' ? data.script : data.yaml;
                this.exportFilename = data.filename;
                this.exportUrl = data.url;
                this.exportAppliedThreshold = threshold;
                this.$nextTick(() => {
                    const el = document.getElementById('export-editor');
                    if (!el) return;
                    el.innerHTML = '';
                    this.exportEditor = CodeMirror(el, {mode: kind === 'script' ? 'javascript' : 'yaml', theme:'material-darker', lineNumbers:true, readOnly:true, lineWrapping:true, value:this.exportedYaml});
                    setTimeout(() => this.exportEditor.refresh(), 50);
                });
            } catch (error) {
                if (revision === this.exportRevision) this.exportError = error.name === 'AbortError'
                    ? '导出超过 20 秒，请确认检测服务已启动后重试。' : error.message;
            } finally {
                clearTimeout(timer);
                if (revision === this.exportRevision) this.isExporting = false;
            }
        },

        async readYamlFile(event){
            const file=event.target.files[0];if(file){this.editor.setValue(await file.text());this.exportProfileName=file.name.replace(/\.ya?ml$/i,'')+'-已检测';}
        },

        async exitApp(){
            await fetch('/api/exit',{method:'POST'});
            this.error='检测程序已退出，离线脚本可继续使用。';
        },

        downloadYaml() {
            if (!this.exportReady) return;
            const blob = new Blob([this.exportedYaml], { type: this.exportKind === 'script' ? 'text/javascript;charset=utf-8' : 'application/yaml;charset=utf-8' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = this.downloadFilename;
            a.click();
            URL.revokeObjectURL(url);
        },

        async copyYaml() {
            if (!this.exportReady) return;
            const revision = this.exportRevision;
            try {
                await navigator.clipboard.writeText(this.exportedYaml);
                if (revision !== this.exportRevision) return;
                this.exportCopied = true;
                if (!this.applyingToOriginal) alert('已复制到剪贴板');
            } catch (e) {
                alert('复制失败');
            }
        },

        importToClash() {
            if (!this.exportReady || this.applyingToOriginal) return;
            if (!this.exportUrl) {
                alert('未找到导出链接');
                return;
            }
            const download = new URL(this.exportUrl, window.location.href);
            download.searchParams.set('name', this.exportDisplayName);
            const fullUrl = encodeURIComponent(download.href);
            const name = encodeURIComponent(this.exportDisplayName);
            // Schema: clash://install-config?url=xxx&name=xxx
            window.location.href = `clash://install-config?url=${fullUrl}&name=${name}`;
        }
    };
}
