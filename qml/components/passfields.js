.pragma library

// GNU pass stores the password on the first line; later lines are often
// "key: value" fields such as "login: alice" or "url: https://example.com".
// Field keys are letters, digits, spaces, '.', '_' or '-'. A colon followed by
// "//" (as in "https://..." or "otpauth://...") does not start a value.
var fieldPattern = /^\s*([A-Za-z0-9_.-][A-Za-z0-9 _.-]*?)\s*:(?!\/\/)\s*(.*)$/;

// Returns the text to put on the clipboard for line number `index` (0-based).
function copyValue(line, index) {
    if (index === 0)
        return line;
    var match = fieldPattern.exec(line);
    return match ? match[2] : line;
}

function clipboardValue(isTotp, otp, value) {
    return isTotp ? (otp || null) : value;
}

// Returns the entries whose name contains `filter` (case-insensitive).
// An empty filter matches nothing, so the full list is never shown by default.
function searchResults(names, filter) {
    var ret = [];
    if (!names || !filter || filter.trim() === "")
        return ret;
    var needle = filter.toUpperCase();
    for (var i = 0; i < names.length; i++) {
        if (names[i].toUpperCase().indexOf(needle) > -1)
            ret.push(names[i]);
    }
    return ret;
}

var mask = "••••••••";

// Text shown instead of a hidden line: its label followed by a mask, so the
// value stays hidden while the line keeps its copy button.
function placeholderText(isTotp, passwordLabel, otpLabel) {
    return (isTotp ? otpLabel : passwordLabel) + " " + mask;
}
