import { useState, type FormEvent } from 'react';
import { Pencil, Plus, Search, Trash2, X } from 'lucide-react';
import type { WafCategory, WafRule } from '../shared/types';
import { CATEGORY_SHORT_LABELS, severityLabel } from './FormatHelpers';

interface RulesViewProps {
  rules: WafRule[];
  loading: boolean;
  onToggleRule: (rule: WafRule) => Promise<void>;
  onCreateRule: (rule: {
    ruleId: string;
    name: string;
    category: WafCategory;
    description: string;
    pattern: string;
    flags: string;
    severity: number;
    weight: number;
    isGate: boolean;
    enabled: boolean;
    remediation: string;
  }) => Promise<void>;
  onUpdateRule: (id: string, patch: Partial<WafRule>) => Promise<void>;
  onDeleteRule: (id: string) => Promise<void>;
  onTestCategory: (category: WafCategory) => void;
}

const CAT_TABS: Array<{ id: 'all' | WafCategory; label: string }> = [
  { id: 'all', label: 'All' },
  { id: 'sqli', label: 'SQL Injection' },
  { id: 'xss', label: 'XSS' },
  { id: 'path_traversal', label: 'Path Traversal' },
  { id: 'cmd_injection', label: 'Command Injection' },
];

export function RulesView({
  rules,
  loading,
  onToggleRule,
  onCreateRule,
  onUpdateRule,
  onDeleteRule,
  onTestCategory,
}: RulesViewProps) {
  const [catFilter, setCatFilter] = useState<'all' | WafCategory>('all');
  const [search, setSearch] = useState('');
  const [modalOpen, setModalOpen] = useState(false);
  const [editingRule, setEditingRule] = useState<WafRule | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const [ruleId, setRuleId] = useState('');
  const [name, setName] = useState('');
  const [category, setCategory] = useState<WafCategory>('sqli');
  const [description, setDescription] = useState('');
  const [pattern, setPattern] = useState('');
  const [severity, setSeverity] = useState(5);
  const [weight, setWeight] = useState(5);
  const [isGate, setIsGate] = useState(false);
  const [remediation, setRemediation] = useState('');

  const openCreateModal = () => {
    setEditingRule(null);
    setRuleId('SQLI-009');
    setName('');
    setCategory('sqli');
    setDescription('');
    setPattern('');
    setSeverity(5);
    setWeight(5);
    setIsGate(false);
    setRemediation('');
    setFormError(null);
    setModalOpen(true);
  };

  const openEditModal = (rule: WafRule) => {
    setEditingRule(rule);
    setRuleId(rule.ruleId);
    setName(rule.name);
    setCategory(rule.category);
    setDescription(rule.description);
    setPattern(rule.pattern);
    setSeverity(rule.severity);
    setWeight(rule.weight);
    setIsGate(rule.isGate);
    setRemediation(rule.remediation);
    setFormError(null);
    setModalOpen(true);
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setFormError(null);
    try {
      if (editingRule) {
        await onUpdateRule(editingRule.id, {
          name,
          category,
          description,
          pattern,
          severity,
          weight,
          isGate,
          remediation,
        });
      } else {
        await onCreateRule({
          ruleId,
          name,
          category,
          description,
          pattern,
          flags: 'i',
          severity,
          weight,
          isGate,
          enabled: true,
          remediation,
        });
      }
      setModalOpen(false);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Could not save rule.');
    } finally {
      setSaving(false);
    }
  };

  const filtered = rules.filter((r) => {
    if (catFilter !== 'all' && r.category !== catFilter) return false;
    if (search.trim()) {
      const hay = `${r.ruleId} ${r.name} ${r.description} ${r.pattern}`.toLowerCase();
      if (!hay.includes(search.trim().toLowerCase())) return false;
    }
    return true;
  });

  const activeCount = rules.filter((r) => r.enabled).length;

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Security rules
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            <span className="font-mono tabular-nums text-slate-900 dark:text-slate-100">{activeCount}</span> of{' '}
            <span className="font-mono tabular-nums text-slate-900 dark:text-slate-100">{rules.length}</span> rules enabled. Gate rules block immediately; others add their weight toward the anomaly threshold.
          </p>
        </div>
        <button
          type="button"
          onClick={openCreateModal}
          className="self-start sm:self-auto inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap shrink-0"
        >
          <Plus className="w-4 h-4" aria-hidden="true" />
          Add rule
        </button>
      </div>

      {/* Filters */}
      <div className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-lg p-4 flex flex-col lg:flex-row lg:items-center gap-3">
        <div className="inline-flex flex-wrap items-center p-1 bg-slate-100 dark:bg-slate-900 rounded-md">
          {CAT_TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setCatFilter(t.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                catFilter === t.id
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
          <input
            type="search"
            aria-label="Search security rules"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search rule ID, name, or pattern…"
            className="w-full h-9 pl-9 pr-3 text-sm bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100"
          />
        </div>
      </div>

      {/* Rules Table */}
      <div className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
        {loading && rules.length === 0 ? (
          <div className="p-6 space-y-3">
            {[0, 1, 2, 3].map((i) => (
              <div key={i} className="h-12 rounded bg-slate-100 dark:bg-slate-800/70 animate-pulse" />
            ))}
          </div>
        ) : filtered.length === 0 ? (
          <div className="p-10 text-center text-sm text-slate-500 dark:text-slate-400">
            No rules match your filter.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/40 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-4 whitespace-nowrap">Rule</th>
                  <th className="py-3 px-4 whitespace-nowrap">Category</th>
                  <th className="py-3 px-4 whitespace-nowrap">Scoring</th>
                  <th className="py-3 px-4 whitespace-nowrap">Status</th>
                  <th className="py-3 px-4 text-right whitespace-nowrap">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-sm">
                {filtered.map((rule) => (
                  <tr
                    key={rule.id}
                    className={`hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors ${
                      rule.enabled ? '' : 'opacity-65'
                    }`}
                  >
                    <td className="py-3.5 px-4 align-top max-w-md">
                      <div className="flex flex-wrap items-baseline gap-2">
                        <span className="font-mono text-xs font-semibold text-blue-700 dark:text-blue-400">
                          {rule.ruleId}
                        </span>
                        <span className="font-medium text-slate-900 dark:text-slate-100">
                          {rule.name}
                        </span>
                      </div>
                      <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                        {rule.description}
                      </p>
                      <code className="block mt-1.5 font-mono text-[11px] text-slate-600 dark:text-slate-400 truncate max-w-md">
                        {rule.pattern}
                      </code>
                    </td>
                    <td className="py-3.5 px-4 align-top text-xs text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      {CATEGORY_SHORT_LABELS[rule.category]}
                    </td>
                    <td className="py-3.5 px-4 align-top text-xs tabular-nums whitespace-nowrap">
                      <div className="font-medium text-slate-900 dark:text-slate-100">
                        {severityLabel(rule.severity)} · Weight {rule.weight}
                      </div>
                      <div className="text-slate-500 dark:text-slate-400 mt-0.5">
                        {rule.isGate ? 'Immediate gate rule' : 'Additive score'}
                      </div>
                    </td>
                    <td className="py-3.5 px-4 align-top whitespace-nowrap">
                      <button
                        type="button"
                        role="switch"
                        aria-checked={rule.enabled}
                        aria-label={`Toggle rule ${rule.ruleId}`}
                        onClick={() => onToggleRule(rule)}
                        className={`px-2.5 py-1 text-xs font-medium rounded border transition-colors ${
                          rule.enabled
                            ? 'bg-emerald-50 text-emerald-800 border-emerald-200 dark:bg-emerald-950/40 dark:text-emerald-300 dark:border-emerald-900'
                            : 'bg-slate-100 text-slate-600 border-slate-300 dark:bg-slate-800 dark:text-slate-400 dark:border-slate-700'
                        }`}
                      >
                        {rule.enabled ? 'Enabled' : 'Disabled'}
                      </button>
                    </td>
                    <td className="py-3.5 px-4 align-top text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1">
                        <button
                          type="button"
                          onClick={() => onTestCategory(rule.category)}
                          className="px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded transition-colors"
                        >
                          Test
                        </button>
                        <button
                          type="button"
                          onClick={() => openEditModal(rule)}
                          aria-label={`Edit rule ${rule.ruleId}`}
                          className="p-1.5 text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 rounded transition-colors"
                        >
                          <Pencil className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => onDeleteRule(rule.id)}
                          aria-label={`Delete rule ${rule.ruleId}`}
                          className="p-1.5 text-slate-500 hover:text-red-600 dark:text-slate-400 dark:hover:text-red-400 hover:bg-slate-100 dark:hover:bg-slate-800 rounded transition-colors"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Create / Edit Rule Modal */}
      {modalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/40 dark:bg-slate-950/70"
          role="dialog"
          aria-modal="true"
          aria-labelledby="rule-modal-title"
          onClick={() => setModalOpen(false)}
        >
          <div
            className="w-full max-w-lg bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <h2 id="rule-modal-title" className="text-base font-semibold text-slate-900 dark:text-slate-100">
                {editingRule ? `Edit ${editingRule.ruleId}` : 'Add custom security rule'}
              </h2>
              <button
                type="button"
                aria-label="Close rule modal"
                onClick={() => setModalOpen(false)}
                className="p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 rounded"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleSubmit} className="p-6 space-y-4 max-h-[80vh] overflow-y-auto">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label htmlFor="modal-rule-id" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Rule ID
                  </label>
                  <input
                    id="modal-rule-id"
                    type="text"
                    required
                    disabled={Boolean(editingRule)}
                    value={ruleId}
                    onChange={(e) => setRuleId(e.target.value.toUpperCase())}
                    placeholder="SQLI-009"
                    className="w-full h-9 px-3 text-sm font-mono bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 disabled:opacity-60"
                  />
                </div>
                <div>
                  <label htmlFor="modal-category" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Category
                  </label>
                  <select
                    id="modal-category"
                    value={category}
                    onChange={(e) => setCategory(e.target.value as WafCategory)}
                    className="w-full h-9 px-3 text-sm bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100"
                  >
                    <option value="sqli">SQL Injection</option>
                    <option value="xss">Cross-Site Scripting (XSS)</option>
                    <option value="path_traversal">Path Traversal</option>
                    <option value="cmd_injection">Command Injection</option>
                  </select>
                </div>
              </div>

              <div>
                <label htmlFor="modal-name" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Rule name
                </label>
                <input
                  id="modal-name"
                  type="text"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="e.g. Hex-Encoded SQL Injection"
                  className="w-full h-9 px-3 text-sm bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100"
                />
              </div>

              <div>
                <label htmlFor="modal-pattern" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Regex pattern (case-insensitive)
                </label>
                <input
                  id="modal-pattern"
                  type="text"
                  required
                  value={pattern}
                  onChange={(e) => setPattern(e.target.value)}
                  placeholder="\\bselect\\b\\s+\\bfrom\\b"
                  className="w-full h-9 px-3 text-xs font-mono bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100"
                />
              </div>

              <div>
                <label htmlFor="modal-description" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Plain-language description
                </label>
                <textarea
                  id="modal-description"
                  rows={2}
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="Explain what attack pattern this rule detects."
                  className="w-full p-2.5 text-sm bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label htmlFor="modal-severity" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Severity (1–6)
                  </label>
                  <input
                    id="modal-severity"
                    type="number"
                    min={1}
                    max={6}
                    value={severity}
                    onChange={(e) => setSeverity(Number(e.target.value))}
                    className="w-full h-9 px-3 text-sm font-mono tabular-nums bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div>
                  <label htmlFor="modal-weight" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Anomaly weight (1–10)
                  </label>
                  <input
                    id="modal-weight"
                    type="number"
                    min={1}
                    max={10}
                    value={weight}
                    onChange={(e) => setWeight(Number(e.target.value))}
                    className="w-full h-9 px-3 text-sm font-mono tabular-nums bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100"
                  />
                </div>
              </div>

              <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={isGate}
                  onChange={(e) => setIsGate(e.target.checked)}
                  className="rounded border-slate-300"
                />
                High-confidence gate rule (blocks immediately regardless of score threshold)
              </label>

              <div>
                <label htmlFor="modal-remediation" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Remediation guidance
                </label>
                <input
                  id="modal-remediation"
                  type="text"
                  value={remediation}
                  onChange={(e) => setRemediation(e.target.value)}
                  placeholder="How developers should fix this issue"
                  className="w-full h-9 px-3 text-sm bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100"
                />
              </div>

              {formError && (
                <div
                  role="alert"
                  className="text-xs text-red-700 dark:text-red-400 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/60 rounded-md px-3 py-2"
                >
                  {formError}
                </div>
              )}

              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setModalOpen(false)}
                  className="px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md"
                >
                  {saving ? 'Saving…' : editingRule ? 'Save changes' : 'Create rule'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
