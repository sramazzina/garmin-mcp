package it.serasoft.garminmcp;

import org.springframework.ai.mcp.annotation.McpTool;
import org.springframework.stereotype.Component;

/**
 * Phase 0 dummy tool: proves that an MCP client can reach the server. It reads no Garmin data.
 */
@Component
class ConnectivityCheckTool {

    @McpTool(name = "phase0_connectivity_check",
            description = "Phase 0 connectivity check. Returns a fixed text; reads no Garmin or health data.",
            annotations = @McpTool.McpAnnotations(
                    readOnlyHint = true,
                    destructiveHint = false,
                    idempotentHint = true,
                    openWorldHint = false))
    String check() {
        return "garmin-mcp phase 0 connectivity check: OK";
    }
}
