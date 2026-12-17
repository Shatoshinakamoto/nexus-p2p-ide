//! IDE Curated Ecosystem Interop Bridge (`Aider`, `Cline`, `Roo Code`, `Continue`,
//! `Crush`, `Serena`, `Context7`, `Playwright MCP`, `Chrome DevTools MCP`, `Repomix`,
//! `Spec Kit`, `BMAD Method`) + Bidirectional Decentralized/Centralized Gateway Discovery.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdeInteropAdapter {
    McpServer,
    CliWorker,
    SkillPack,
}

#[derive(Debug, Clone, Copy)]
pub struct IdeEcosystemTool {
    pub id: &'static str,
    pub adapter: IdeInteropAdapter,
    pub repo_url: &'static str,
}

pub const IDE_ECOSYSTEM_TOOLS: &[IdeEcosystemTool] = &[
    IdeEcosystemTool {
        id: "serena",
        adapter: IdeInteropAdapter::McpServer,
        repo_url: "https://github.com/oraios/serena",
    },
    IdeEcosystemTool {
        id: "context7",
        adapter: IdeInteropAdapter::McpServer,
        repo_url: "https://github.com/upstash/context7",
    },
    IdeEcosystemTool {
        id: "playwright-mcp",
        adapter: IdeInteropAdapter::McpServer,
        repo_url: "https://github.com/microsoft/playwright-mcp",
    },
    IdeEcosystemTool {
        id: "chrome-devtools-mcp",
        adapter: IdeInteropAdapter::McpServer,
        repo_url: "https://github.com/ChromeDevTools/chrome-devtools-mcp",
    },
    IdeEcosystemTool {
        id: "repomix",
        adapter: IdeInteropAdapter::CliWorker,
        repo_url: "https://github.com/yamadashy/repomix",
    },
    IdeEcosystemTool {
        id: "aider",
        adapter: IdeInteropAdapter::CliWorker,
        repo_url: "https://github.com/aider-ai/aider",
    },
    IdeEcosystemTool { id: "cline", adapter: IdeInteropAdapter::SkillPack, repo_url: "https://github.com/cline/cline" },
    IdeEcosystemTool {
        id: "roo-code",
        adapter: IdeInteropAdapter::SkillPack,
        repo_url: "https://github.com/RooCodeInc/Roo-Code",
    },
    IdeEcosystemTool {
        id: "spec-kit",
        adapter: IdeInteropAdapter::SkillPack,
        repo_url: "https://github.com/github/spec-kit",
    },
    IdeEcosystemTool {
        id: "bmad-method",
        adapter: IdeInteropAdapter::SkillPack,
        repo_url: "https://github.com/bmad-code-org/BMAD-METHOD",
    },
];

pub fn select_gateway_discovery_order(
    allow_mesh: bool,
    allow_central: bool,
    mesh_reachable: bool,
    central_reachable: bool,
) -> Vec<&'static str> {
    let mut out = Vec::new();
    if allow_mesh && mesh_reachable {
        out.push("decentralized_mesh");
    }
    if allow_mesh && allow_central && mesh_reachable && central_reachable {
        out.push("mesh_discovered_central");
    }
    if allow_central && central_reachable {
        out.push("central_fallback");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ide_ecosystem_tools_and_failsafe_gateway_discovery() {
        assert!(IDE_ECOSYSTEM_TOOLS.len() >= 10);
        assert_eq!(select_gateway_discovery_order(true, false, true, true), vec!["decentralized_mesh"]);
        assert_eq!(select_gateway_discovery_order(true, true, false, true), vec!["central_fallback"]);
        assert_eq!(
            select_gateway_discovery_order(true, true, true, true),
            vec!["decentralized_mesh", "mesh_discovered_central", "central_fallback"]
        );
    }
}
