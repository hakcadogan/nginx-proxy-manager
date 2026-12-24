type Props = {
  editLabel: string;
  deleteLabel: string;
  onEdit?: () => void;
  onDelete: () => void;
};

export default function RowActions({ editLabel, deleteLabel, onEdit, onDelete }: Props) {
  return (
    <div className="action-icons">
      {onEdit && (
        <button type="button" className="icon-btn secondary" title={editLabel} aria-label={editLabel} onClick={onEdit}>
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M12 20h9" />
            <path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z" />
          </svg>
        </button>
      )}
      <button type="button" className="icon-btn danger" title={deleteLabel} aria-label={deleteLabel} onClick={onDelete}>
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M3 6h18" />
          <path d="M8 6V4h8v2" />
          <path d="M19 6l-1 14H6L5 6" />
          <path d="M10 11v6" />
          <path d="M14 11v6" />
        </svg>
      </button>
    </div>
  );
}
