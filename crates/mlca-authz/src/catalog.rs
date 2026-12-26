use mlca_protocol::{
    MlcaConfig, RegisteredTool, RegisteredWorkspace, ToolConfig, WorkspaceConfig, WorkspacePerm,
};
use std::collections::{BTreeMap, HashSet};
use thiserror::Error;

/// Immutable pre-registered workspace & tool catalog loaded from `config.toml`.
/// Strictly rejects any workspace or tool not pre-registered on the host (`docs/02 §1.2`).
#[derive(Debug, Clone)]
pub struct Catalog {
    workspaces: Vec<WorkspaceConfig>,
    tools: Vec<ToolConfig>,
}

/// Verified static launch specification resolved solely from host `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedLaunchSpec {
    pub workspace: WorkspaceConfig,
    pub tool: ToolConfig,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CatalogError {
    #[error("workspace '{0}' is not pre-registered")]
    WorkspaceNotFound(String),
    #[error("tool '{0}' is not pre-registered")]
    ToolNotFound(String),
    #[error("tool '{tool_id}' is not permitted in workspace '{workspace_id}'")]
    ToolNotAllowedInWorkspace {
        tool_id: String,
        workspace_id: String,
    },
}

impl Catalog {
    pub fn from_config(config: &MlcaConfig) -> Self {
        Self {
            workspaces: config.workspaces.clone(),
            tools: config.tools.clone(),
        }
    }

    pub fn workspace_exists(&self, workspace_id: &str) -> bool {
        self.workspaces.iter().any(|w| w.id == workspace_id)
    }

    pub fn validate_workspace_ids(&self, ids: &[String]) -> Result<(), CatalogError> {
        for id in ids {
            if !self.workspace_exists(id) {
                return Err(CatalogError::WorkspaceNotFound(id.clone()));
            }
        }
        Ok(())
    }

    /// Resolve a `(workspace_id, tool_id)` pair strictly against host pre-registered entries.
    pub fn resolve_launch(
        &self,
        workspace_id: &str,
        tool_id: &str,
    ) -> Result<ResolvedLaunchSpec, CatalogError> {
        let workspace = self
            .workspaces
            .iter()
            .find(|w| w.id == workspace_id)
            .cloned()
            .ok_or_else(|| CatalogError::WorkspaceNotFound(workspace_id.to_owned()))?;
        let tool = self
            .tools
            .iter()
            .find(|t| t.id == tool_id)
            .cloned()
            .ok_or_else(|| CatalogError::ToolNotFound(tool_id.to_owned()))?;
        if !tool.allowed_workspaces.iter().any(|w| w == workspace_id) {
            return Err(CatalogError::ToolNotAllowedInWorkspace {
                tool_id: tool_id.to_owned(),
                workspace_id: workspace_id.to_owned(),
            });
        }
        Ok(ResolvedLaunchSpec { workspace, tool })
    }

    /// Returns ONLY workspaces and compatible tools visible to a device with `allowed_workspaces`.
    /// Never leaks the existence of unauthorized workspaces (`docs/02 §4.1`).
    pub fn visible_for_device(
        &self,
        allowed_workspaces: &[String],
        perms: &[WorkspacePerm],
    ) -> (
        Vec<RegisteredWorkspace>,
        Vec<RegisteredTool>,
        BTreeMap<String, Vec<WorkspacePerm>>,
    ) {
        let allowed_set: HashSet<&str> = allowed_workspaces.iter().map(String::as_str).collect();
        let has_view = perms.contains(&WorkspacePerm::View);

        if !has_view {
            return (Vec::new(), Vec::new(), BTreeMap::new());
        }

        let mut workspaces = Vec::new();
        let mut role_map = BTreeMap::new();
        for ws in &self.workspaces {
            if allowed_set.contains(ws.id.as_str()) {
                workspaces.push(RegisteredWorkspace {
                    workspace_id: ws.id.clone(),
                    display_name: ws.display_name.clone(),
                    environment_label: ws.environment_label(),
                });
                role_map.insert(ws.id.clone(), perms.to_vec());
            }
        }

        let mut tools = Vec::new();
        for tool in &self.tools {
            let compatible: Vec<String> = tool
                .allowed_workspaces
                .iter()
                .filter(|w| allowed_set.contains(w.as_str()))
                .cloned()
                .collect();
            if !compatible.is_empty() {
                tools.push(RegisteredTool {
                    tool_id: tool.id.clone(),
                    display_name: tool.display_name.clone(),
                    family: tool.family,
                    compatible_workspaces: compatible,
                });
            }
        }

        (workspaces, tools, role_map)
    }
}
