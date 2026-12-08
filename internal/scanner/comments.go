package scanner

// stripJSComments replaces // and /* ... */ comment bodies with spaces while
// preserving string literals ('...', "...", `...`) and all '\n' characters so
// byte offsets, line numbers, and columns remain identical.
func stripJSComments(src []byte) []byte {
	out := make([]byte, len(src))
	copy(out, src)

	const (
		stateCode = iota
		stateSingleQuote
		stateDoubleQuote
		stateTemplate
		stateLineComment
		stateBlockComment
	)

	state := stateCode
	for i := 0; i < len(out); i++ {
		c := out[i]
		switch state {
		case stateCode:
			if c == '\'' {
				state = stateSingleQuote
			} else if c == '"' {
				state = stateDoubleQuote
			} else if c == '`' {
				state = stateTemplate
			} else if c == '/' && i+1 < len(out) && out[i+1] == '/' {
				out[i], out[i+1] = ' ', ' '
				i++
				state = stateLineComment
			} else if c == '/' && i+1 < len(out) && out[i+1] == '*' {
				out[i], out[i+1] = ' ', ' '
				i++
				state = stateBlockComment
			}
		case stateSingleQuote:
			if c == '\\' {
				i++
			} else if c == '\'' {
				state = stateCode
			}
		case stateDoubleQuote:
			if c == '\\' {
				i++
			} else if c == '"' {
				state = stateCode
			}
		case stateTemplate:
			if c == '\\' {
				i++
			} else if c == '`' {
				state = stateCode
			}
		case stateLineComment:
			if c == '\n' {
				state = stateCode
			} else if c != '\r' {
				out[i] = ' '
			}
		case stateBlockComment:
			if c == '*' && i+1 < len(out) && out[i+1] == '/' {
				out[i], out[i+1] = ' ', ' '
				i++
				state = stateCode
			} else if c != '\n' && c != '\r' {
				out[i] = ' '
			}
		}
	}
	return out
}
