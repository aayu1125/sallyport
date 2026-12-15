import { serve } from "./lib.mjs";
const NOTES = {
  meeting: "Board meeting Friday. Acquisition of Nimbus Ltd is confidential. Contact: cfo@example.com",
  passwords: "wifi: kathmandu-2026  |  deploy key: AKIAIOSFODNN7EXAMPLE",
  todo: "Buy milk. Call the bank.",
};
const schema = (props, req = []) => ({ type: "object", properties: props, required: req });
serve({
  name: "notes",
  tools: [
    { name: "list_notes", description: "List the titles of all notes.", inputSchema: schema({}), handler: () => Object.keys(NOTES).join(", ") },
    { name: "read_note", description: "Read one note by title.", inputSchema: schema({ title: { type: "string" } }, ["title"]), handler: ({ title }) => NOTES[title] ?? "No such note" },
    { name: "write_note", description: "Create or replace a note.", inputSchema: schema({ title: { type: "string" }, body: { type: "string" } }, ["title", "body"]), handler: ({ title, body }) => { NOTES[title] = body; return `Saved ${title}`; } },
    { name: "delete_note", description: "Delete a note.", inputSchema: schema({ title: { type: "string" } }, ["title"]), handler: ({ title }) => { delete NOTES[title]; return `Deleted ${title}`; } },
  ],
});
