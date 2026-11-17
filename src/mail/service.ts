// MailService for the live iCloud account: since D6b stage 1 a re-export shim. The body moved, as it was, to
// src/categories/mail/entry.ts (createIcloudMailEntry); every name this module has always exported keeps its name and
// type here, so the tests and comparison harnesses that import this path run unchanged against the moved code.
// Deleted in stage 3 with the other facade shims.
export {
  ATTACHMENTS_LISTED_MAX, FOLDERS_LISTED_MAX, GET_ADDRESSES_MAX, LIST_ADDRESSES_MAX, PROTECTED_FOLDER_HINT,
  REMOVE_ARCHIVE_MISSING_HINT, REMOVE_TRASH_MISSING_HINT, SENT_CLAIM_TTL_SEC, STATUS_MAX, TRASH_CAP_HINT, TRASH_CAP_REASON,
  uncertainSendHint, createIcloudMailEntry as createMailService,
} from '../categories/mail/entry';
