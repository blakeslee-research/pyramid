// D6b stage 1: the calendar facade moved, statement for statement, to src/categories/calendar/entry.ts. This file is a
// temporary re-export shim under the old names, so every caller and test that imports it runs unchanged against the moved
// code. It is deleted in stage 3.
export { __setIcsMutatorForTest, createCalendarEntry as createCalendarService } from '../categories/calendar/entry';
