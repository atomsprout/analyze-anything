import type { App } from "../app";
import { clear, el } from "../dom";
import type { DiscoveryPlan, DiscoveryProvider, DiscoveryResult, DiscoverySettings, Opened } from "../types";

function providerName(provider: DiscoveryProvider): string {
  return provider === "deepseek" ? "DeepSeek" : "Anthropic";
}

function setupForm(app: App, settings: DiscoverySettings, onSaved: () => void): HTMLFormElement {
  const { t, backend } = app;
  const provider = el("select", { "aria-label": t("format_provider") },
    el("option", { value: "deepseek" }, "DeepSeek"), el("option", { value: "anthropic" }, "Anthropic"),
  );
  provider.value = settings.provider ?? "deepseek";
  const key = el("input", { type: "password", "aria-label": t("format_key"), placeholder: settings.provider ? t("format_keep_key") : "" });
  key.autocomplete = "off";
  key.spellcheck = false;
  const automatic = el("input", { type: "checkbox", checked: settings.provider !== null ? settings.automatic : true });
  const save = el("button", { type: "submit", class: "btn" }, t("format_save_key"));
  const notice = el("p", { class: "muted small", role: "status" }, settings.provider ? t("format_active", { provider: providerName(settings.provider) }) : "");
  return el("form", {
    class: "format-setup",
    onsubmit: async (event) => {
      event.preventDefault();
      const value = key.value.trim();
      const selected = provider.value === "anthropic" ? "anthropic" : "deepseek";
      save.disabled = true;
      key.value = "";
      try {
        await backend.discoveryConfigure(selected, value, automatic.checked);
        app.toast(t("format_settings_saved"));
        onSaved();
      } catch (error) {
        notice.textContent = String(error);
      } finally {
        save.disabled = false;
      }
    },
  },
    el("label", null, t("format_provider"), provider),
    el("label", null, t("format_key"), key),
    el("label", { class: "row format-auto" }, automatic, t("format_automatic")),
    save,
    notice,
  );
}

export function discoverySetup(app: App, onSaved: () => void = () => undefined): HTMLDetailsElement {
  const body = el("div", { class: "format-setup-body" });
  const element = el("details", { class: "format-settings" }, el("summary", null, app.t("format_settings")), body);
  const load = async () => {
    try {
      const settings = await app.backend.discoverySettings();
      clear(body).append(el("p", { class: "muted small" }, app.t("format_setup_intro")), setupForm(app, settings, () => {
        onSaved();
        if (element.isConnected) void load();
      }));
    } catch (error) {
      clear(body).append(el("p", { role: "alert" }, String(error)));
    }
  };
  element.addEventListener("toggle", () => {
    if (element.open) void load();
    else clear(body);
  });
  return element;
}

export function discoveryPanel(app: App, opened: Opened, reanalyze: (path: string) => void, closeOther: () => void) {
  const { t, backend } = app;
  const body = el("div", { class: "ai-body" });
  const button = el("button", { type: "button", class: "btn format-toggle", "aria-pressed": "false" }, t("format_title"));
  const close = () => {
    if (element.hidden) return false;
    element.hidden = true;
    button.setAttribute("aria-pressed", "false");
    return true;
  };
  const element = el("aside", { class: "ai-panel format-panel", hidden: true, "aria-label": t("format_title") },
    el("header", { class: "ai-head" },
      el("strong", { class: "grow" }, t("format_title")),
      el("button", { type: "button", class: "plain", "aria-label": t("close"), onclick: close }, "✕"),
    ),
    body,
  );
  const show = () => {
    closeOther();
    element.hidden = false;
    button.setAttribute("aria-pressed", "true");
  };
  let searching = false;

  const disclosure = (plan: DiscoveryPlan, provider: DiscoveryProvider) =>
    el("p", { class: "ai-sends" }, t("format_disclosure", { provider: providerName(provider), extensions: plan.extensions.map((ext) => `.${ext}`).join(", ") }));

  const results = (made: DiscoveryResult) => {
    const matched = made.check.artifacts.filter((item) => item.status === "candidate_match");
    const ambiguous = made.check.artifacts.filter((item) => item.status === "ambiguous").length;
    const incomplete = made.check.artifacts.filter((item) => ["header_limit", "incomplete_header"].includes(item.status)).length;
    return [
      el("p", { class: "ai-banner" }, t(matched.length ? "format_heuristic" : "format_none")),
      ambiguous ? el("p", { class: "muted small" }, t("format_ambiguous", { n: ambiguous })) : null,
      incomplete ? el("p", { class: "muted small" }, t("format_incomplete", { n: incomplete })) : null,
      made.research.skipped_extensions || made.research.searches.some((item) => !["candidates", "no_candidates", "no_search_results"].includes(item.status))
        ? el("p", { class: "muted small" }, t("format_search_problem")) : null,
      ...matched.map((item) => el("section", { class: "format-match" },
        el("strong", { class: "mono small" }, item.artifact),
        item.attempts.filter((attempt) => attempt.check.status === "matched").map((attempt) => el("div", { class: "format-match" },
          el("strong", null, attempt.format),
          el("p", { class: "muted small", title: attempt.source.url }, attempt.source.title),
          el("p", { class: "muted small" }, attempt.source.url),
          el("ul", { class: "ai-list" }, (attempt.check.observations ?? []).map(({ field, evidence }) =>
            el("li", { class: "small" }, field, " · ", t("format_offsets", { offset: evidence.location.bytes.offset, value: evidence.value })),
          )),
        )),
      )),
    ];
  };

  const showPlan = (plan: DiscoveryPlan, made = plan.saved) => {
    clear(body);
    if (made) for (const node of results(made)) if (node) body.append(node);
    if (!plan.extensions.length) {
      if (!made) body.append(el("p", { class: "muted" }, t("format_no_suffix")));
      return;
    }
    if (!plan.live) {
      if (!made) {
        body.append(el("p", { class: "muted" }, t("format_live_needed")));
        if (opened.entry.source && opened.source_present) {
          const source = opened.entry.source;
          body.append(el("button", { type: "button", class: "btn", onclick: () => reanalyze(source) }, t("reanalyze")));
        }
      }
      return;
    }
    const { provider } = plan.settings;
    if (!provider) {
      body.append(el("p", null, t("format_need_key")), discoverySetup(app, () => void load(false)));
      return;
    }
    body.append(disclosure(plan, provider), el("button", { type: "button", class: "btn primary", onclick: () => void start(plan, provider) }, t("format_lookup")));
  };

  async function start(plan: DiscoveryPlan, provider: DiscoveryProvider) {
    if (searching) return;
    searching = true;
    clear(body).append(el("p", { class: "ai-running", role: "status" }, t("format_running")), disclosure(plan, provider));
    try {
      showPlan(plan, await backend.discoveryRun(opened.entry.id));
    } catch (error) {
      showPlan(plan);
      body.prepend(el("p", { class: "ai-problem", role: "alert" }, String(error)));
    } finally {
      searching = false;
    }
  }

  async function load(automatic: boolean) {
    if (searching) return;
    try {
      const plan = await backend.discoveryPlan(opened.entry.id);
      const { provider } = plan.settings;
      if (automatic) {
        if (plan.settings.automatic && provider && plan.live && plan.extensions.length && element.isConnected) {
          show();
          await start(plan, provider);
        }
      } else showPlan(plan);
    } catch (error) {
      if (!automatic) clear(body).append(el("p", { role: "alert" }, String(error)));
    }
  }

  button.addEventListener("click", () => {
    if (close()) return;
    show();
    void load(false);
  });
  return { element, button, close, startAutomatic: () => void load(true) };
}
