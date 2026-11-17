// D6b stage 1: the calendar tool definitions moved to src/categories/calendar/tools.ts (tool specs, registered by
// src/gateway/tools.ts). This file registers nothing any more; it re-exports the helpers other modules import from it.
export {
  explainCalendarWrite, noteUnexpandedEvent, noteUnexpandedListing, type CalendarWriteKind,
} from '../../categories/calendar/tools';
