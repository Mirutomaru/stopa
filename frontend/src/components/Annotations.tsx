/**
 * E3-3 EVOLUCE — sdílený panel analytických poznámek a tagů (case i soubor).
 * Vložen na dvou místech: Dashboard (target_kind="case") a ArtifactDetail
 * (target_kind="artifact" + targetId=file_id). Poznámky = karty, tagy = chips;
 * append-only revize s hash chainem — ``chain_ok=false`` → fail-closed warning.
 * RBAC: analyst (read-only) dostane od API 403 na write operacích → viditelná chyba.
 */
import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { api, ApiError } from "../lib/api";
import type { AnnotationsPayload } from "../lib/api";
import { useI18n } from "../i18n";

interface Props {
  caseId: string;
  targetKind: "case" | "artifact";
  /** Povinné pro target_kind="artifact" (ID souboru). */
  targetId?: string;
}

export default function AnnotationsPanel({ caseId, targetKind, targetId }: Props) {
  const { t } = useI18n();
  const [data, setData] = useState<AnnotationsPayload | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [noteText, setNoteText] = useState("");
  const [tagText, setTagText] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setData(
        await api.annotations(caseId, {
          target_kind: targetKind,
          ...(targetId ? { target_id: targetId } : {}),
        }),
      );
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
    }
  }, [caseId, targetKind, targetId]);

  useEffect(() => {
    void load();
  }, [load]);

  async function onAddNote(e: FormEvent) {
    e.preventDefault();
    const text = noteText.trim();
    if (!text || busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.annotationAdd(caseId, { target_kind: targetKind, kind: "note", text, target_id: targetId ?? null });
      setNoteText("");
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function onAddTag(e: FormEvent) {
    e.preventDefault();
    const text = tagText.trim();
    if (!text || busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.annotationAdd(caseId, { target_kind: targetKind, kind: "tag", text, target_id: targetId ?? null });
      setTagText("");
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function onRemove(annotationId: string) {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.annotationDelete(caseId, annotationId); // tombstone — idempotentní
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  const notes = (data?.annotations ?? []).filter((a) => a.kind === "note");
  const tags = (data?.annotations ?? []).filter((a) => a.kind === "tag");

  return (
    <section className="card" style={{ marginTop: 16 }} data-testid="annotations-panel">
      <h2>{t("annotations_heading")}</h2>
      {error && <div className="error">{t("error_prefix")} {error}</div>}
      {!data && !error && <div className="muted">{t("loading")}</div>}
      {data && (
        <>
          {/* Fail-closed: revizní hash řetězec porušen → explicitní varování */}
          {!data.chain_ok && (
            <div className="error" data-testid="annotations-chain-broken">
              ⚠ {t("annotations_chain_broken")}
            </div>
          )}
          {notes.length === 0 && tags.length === 0 && (
            <div className="muted">{t("annotations_empty")}</div>
          )}

          {/* Tagy — chips se smazáním */}
          {tags.length > 0 && (
            <p data-testid="annotations-tags">
              {tags.map((a) => (
                <span key={a.annotation_id} className="pill" style={{ marginRight: 8 }}>
                  #{String(a.text)}{" "}
                  <button
                    aria-label={`${t("annotation_delete")} #${String(a.text)}`}
                    onClick={() => void onRemove(a.annotation_id)}
                  >
                    ✕
                  </button>
                </span>
              ))}
            </p>
          )}

          {/* Poznámky — karty (text, autor, čas, smazat) */}
          {notes.map((a) => (
            <div key={a.annotation_id} style={{ marginTop: 8 }} data-testid={`annotation-${a.annotation_id}`}>
              <p>{String(a.text)}</p>
              <p className="muted">
                {new Date(String(a.created_at_utc)).toLocaleString()} · {String(a.author ?? "—")}{" "}
                <button aria-label={`${t("annotation_delete")}: ${String(a.text).slice(0, 30)}`} onClick={() => void onRemove(a.annotation_id)}>
                  ✕
                </button>
              </p>
            </div>
          ))}

          {/* Nová poznámka */}
          <form onSubmit={(e) => void onAddNote(e)} className="row" style={{ marginTop: 12 }}>
            <textarea
              value={noteText}
              onChange={(e) => setNoteText(e.target.value)}
              placeholder={t("annotation_note_placeholder")}
              aria-label={t("annotation_new_note")}
              rows={2}
            />
            <button type="submit" disabled={busy || !noteText.trim()}>
              {t("annotation_add_note_btn")}
            </button>
          </form>

          {/* Nový tag */}
          <form onSubmit={(e) => void onAddTag(e)} className="row">
            <input
              value={tagText}
              onChange={(e) => setTagText(e.target.value)}
              placeholder={t("annotation_tag_placeholder")}
              aria-label={t("annotation_new_tag")}
            />
            <button type="submit" disabled={busy || !tagText.trim()}>
              {t("annotation_add_tag_btn")}
            </button>
          </form>
        </>
      )}
    </section>
  );
}
