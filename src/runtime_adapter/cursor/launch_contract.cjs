"use strict";

const path = require("node:path");

// This is the managed ACP route only. Print mode, editor `cursor`, worker
// servers, resume, workspace flags and delegation commands require different
// contracts; passing them through would load unguarded vendor entry points.
function validateManagedCursorLaunch({ argv, root, boundRoot }) {
  if (!Array.isArray(argv) || argv.length !== 1 || argv[0] !== "acp") {
    throw new Error("managed Cursor requires exactly the pinned acp command");
  }
  if (
    typeof root !== "string" || root.length === 0 || root.includes("\0") ||
    !path.isAbsolute(root) || root !== boundRoot
  ) {
    throw new Error("managed Cursor package root differs from its source binding");
  }
  return Object.freeze({ root, argv: Object.freeze([...argv]) });
}

module.exports = Object.freeze({ validateManagedCursorLaunch });
