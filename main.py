from fastmcp import FastMCP
from pymetasploit3.msfrpc import MsfRpcClient
from typing import Dict, Any

mcp = FastMCP("Advanced Metasploit Server")

class MetasploitManager:
    def __init__(self):
        self.client = None
        self.connect()
    
    def connect(self):
        """Establish connection to Metasploit RPC"""
        try:
            # Use MsfRpcClient instead of msfrpc.Msfrpc
            self.client = MsfRpcClient('myName')  # Only password needed for default settings
        except Exception as e:
            print(f"Metasploit connection failed: {e}")
    
    @mcp.tool()
    def list_modules(self, module_type: str = "exploits") -> list:
        """List available Metasploit modules by type (exploits, payloads, auxiliary)"""
        try:
            # pymetasploit3 uses different syntax - access modules directly
            if module_type == "exploits":
                return list(self.client.modules.exploits.keys())
            elif module_type == "payloads":
                return list(self.client.modules.payloads.keys())
            elif module_type == "auxiliary":
                return list(self.client.modules.auxiliary.keys())
            else:
                return [f"Unknown module type: {module_type}"]
        except Exception as e:
            return [f"Error listing {module_type}: {str(e)}"]
    
    @mcp.tool()
    def module_info(self, module_path: str) -> Dict[str, Any]:
        """Get detailed information about a specific module"""
        try:
            # Get module info using pymetasploit3 syntax
            module = self.client.modules.use('exploit', module_path)
            return {
                "name": module_path,
                "description": getattr(module, 'description', 'No description'),
                "references": getattr(module, 'references', [])
            }
        except Exception as e:
            return {"error": f"Failed to get module info: {str(e)}"}
    
    @mcp.tool()
    def check_vulnerability(self, target: str, module_path: str) -> Dict[str, Any]:
        """Check if a target is vulnerable using a specific module"""
        try:
            # Create and configure the exploit module
            exploit = self.client.modules.use('exploit', module_path)
            exploit['RHOSTS'] = target
            
            # Execute check (simplified - actual implementation may vary)
            result = exploit.check()
            return {
                "target": target,
                "module": module_path,
                "vulnerable": result,
                "message": "Vulnerability check completed"
            }
        except Exception as e:
            return {"error": f"Vulnerability check failed: {str(e)}"}

# Initialize the Metasploit manager
msf_manager = MetasploitManager()

if __name__ == "__main__":
    mcp.run(transport='sse', port=9000)

