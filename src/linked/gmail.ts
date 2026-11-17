// Gmail mail, read-only: since D6b stage 1 a re-export shim. The body moved, as it was, to src/categories/mail/entry.ts
// (createGmailMailEntry); every name this module has always exported keeps its name and type here. Deleted in stage 3
// with the other facade shims.
export { ALL_MAIL, GMAIL_ROLE_LABELS, createGmailMailEntry as createGmailMailService } from '../categories/mail/entry';
