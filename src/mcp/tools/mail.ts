// mail_* tools: since D6b stage 1 this module registers nothing. The tool definitions moved, as they were, to
// src/categories/mail/tools.ts (MAIL_TOOLS, registered by src/gateway/tools.ts); it only re-exports the helpers other
// modules and tests import from this path. Deleted in stage 3.
export { defined, explainRemove, explainSend, readableAccounts } from '../../categories/mail/tools';
