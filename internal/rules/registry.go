package rules

import "safeskill/internal/types"

func BuiltinRules() []types.Rule {
	return []types.Rule{
		ShellExecRule{},
		DynamicEvalRule{},
		SensitiveCredRule{},
		SuspiciousEndpointRule{},
		CIWorkflowRule{},
		PythonRule{},
		NetworkRule{},
		EnvAccessRule{},
		ObfuscationRule{},
		ChildProcessRule{},
	}
}
