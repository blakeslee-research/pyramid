// Microsoft 365 mail (Graph), read-only: since D6b stage 1 a re-export shim. The body moved, as it was, to
// src/categories/mail/entry.ts (createGraphMailEntry); every name this module has always exported keeps its name and
// type here. Deleted in stage 3 with the other facade shims.
export { GRAPH_FOLDERS_MAX, GRAPH_ROLE_FOLDERS, createGraphMailEntry as createGraphMailService } from '../categories/mail/entry';
