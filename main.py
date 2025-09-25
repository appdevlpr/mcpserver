from fastmcp import FastMCP
from pymetasploit3.msfrpc import MsfRpcClient
from typing import Dict, Any, List

mcp = FastMCP("Advanced Metasploit Server")

class MetasploitManager:
    def __init__(self, password: str, server: str = "127.0.0.1", port: int = 55553, ssl: bool = False):
        self.client = None
        self.password = password
        self.server = server
        self.port = port
        self.ssl = ssl
        self.connect()

    def connect(self):
        """Establish connection to Metasploit RPC server"""
        try:
            self.client = MsfRpcClient(
                password=self.password,
                server=self.server,
                port=self.port,
                ssl=self.ssl
            )
            # Test connection
            version = self.client.call('core.version')
            print(f"Connected to Metasploit RPC server. Version: {version}")
        except Exception as e:
            print(f"Metasploit connection failed: {e}")
            raise

    @mcp.tool()
    def list_modules(self, module_type: str = "exploits") -> List[str]:
        """List available Metasploit modules by type (exploits, payloads, auxiliary, post)"""
        try:
            if module_type == "exploits":
                return self.client.modules.exploits
            elif module_type == "payloads":
                return self.client.modules.payloads
            elif module_type == "auxiliary":
                return self.client.modules.auxiliary
            elif module_type == "post":
                return self.client.modules.post
            else:
                return [f"Unknown module type: {module_type}. Use: exploits, payloads, auxiliary, post"]
        except Exception as e:
            return [f"Error listing {module_type}: {str(e)}"]

    @mcp.tool()
    def module_info(self, module_type: str, module_path: str) -> Dict[str, Any]:
        """Get detailed information about a specific module"""
        try:
            module = self.client.modules.use(module_type, module_path)
            return {
                "name": module_path,
                "type": module_type,
                "description": module.description,
                "options": module.options,
                "required_options": module.missing_required
            }
        except Exception as e:
            return {"error": f"Failed to get module info: {str(e)}"}

    @mcp.tool()
    def run_exploit(self, module_path: str, rhosts: str, lhost: str = None, lport: str = None, 
                   payload: str = None, **options) -> Dict[str, Any]:
        """Execute an exploit module against target hosts"""
        try:
            # Create exploit module
            exploit = self.client.modules.use('exploit', module_path)
            
            # Set basic options
            exploit['RHOSTS'] = rhosts
            
            # Set additional options provided by user
            for key, value in options.items():
                if key.upper() in exploit.options:
                    exploit[key.upper()] = value
            
            # Execute with or without specific payload
            if payload:
                # Configure payload if specified
                payload_obj = self.client.modules.use('payload', payload)
                if lhost:
                    payload_obj['LHOST'] = lhost
                if lport:
                    payload_obj['LPORT'] = lport
                result = exploit.execute(payload=payload_obj)
            else:
                result = exploit.execute()
            
            return {
                "module": module_path,
                "targets": rhosts,
                "job_id": result.get('job_id'),
                "uuid": result.get('uuid'),
                "status": "executed"
            }
        except Exception as e:
            return {"error": f"Exploit execution failed: {str(e)}"}

    @mcp.tool()
    def run_auxiliary(self, module_path: str, **options) -> Dict[str, Any]:
        """Run an auxiliary module (scanners, info gathering, etc.)"""
        try:
            auxiliary = self.client.modules.use('auxiliary', module_path)
            
            # Set module options
            for key, value in options.items():
                if key.upper() in auxiliary.options:
                    auxiliary[key.upper()] = value
            
            result = auxiliary.execute()
            
            return {
                "module": module_path,
                "job_id": result.get('job_id'),
                "uuid": result.get('uuid'),
                "status": "executed"
            }
        except Exception as e:
            return {"error": f"Auxiliary module execution failed: {str(e)}"}

    @mcp.tool()
    def check_vulnerability(self, module_path: str, rhosts: str, **options) -> Dict[str, Any]:
        """Check if a target is vulnerable using a specific module"""
        try:
            module = self.client.modules.use('exploit', module_path)
            module['RHOSTS'] = rhosts
            
            # Set additional options
            for key, value in options.items():
                if key.upper() in module.options:
                    module[key.upper()] = value
            
            # Run vulnerability check
            result = module.check()
            
            return {
                "module": module_path,
                "target": rhosts,
                "vulnerable": result if result else False,
                "message": "Vulnerability check completed"
            }
        except Exception as e:
            return {"error": f"Vulnerability check failed: {str(e)}"}

    @mcp.tool()
    def list_sessions(self) -> Dict[str, Any]:
        """List all active Metasploit sessions"""
        try:
            sessions = self.client.sessions.list
            return {
                "session_count": len(sessions),
                "sessions": sessions
            }
        except Exception as e:
            return {"error": f"Failed to list sessions: {str(e)}"}

    @mcp.tool()
    def session_command(self, session_id: str, command: str) -> Dict[str, Any]:
        """Execute a command in an active session"""
        try:
            session = self.client.sessions.session(session_id)
            session.write(command)
            
            # Read command output with a brief delay
            import time
            time.sleep(2)  # Allow time for command execution
            output = session.read()
            
            return {
                "session_id": session_id,
                "command": command,
                "output": output
            }
        except Exception as e:
            return {"error": f"Session command failed: {str(e)}"}

    @mcp.tool()
    def generate_payload(self, payload_name: str, output_format: str = "exe", 
                        lhost: str = None, lport: str = "4444", **options) -> Dict[str, Any]:
        """Generate a payload file"""
        try:
            payload = self.client.modules.use('payload', payload_name)
            
            # Set basic options
            if lhost:
                payload['LHOST'] = lhost
            payload['LPORT'] = lport
            
            # Set additional options
            for key, value in options.items():
                if key.upper() in payload.options:
                    payload[key.upper()] = value
            
            # Configure run options for format
            run_options = {'Format': output_format}
            
            # Generate payload
            data = payload.payload_generate(run_options)
            
            # Save to file
            filename = f"payload_{payload_name.replace('/', '_')}.{output_format}"
            if isinstance(data, str):
                with open(filename, 'w') as f:
                    f.write(data)
            else:
                with open(filename, 'wb') as f:
                    f.write(data)
            
            return {
                "payload": payload_name,
                "format": output_format,
                "filename": filename,
                "status": "generated"
            }
        except Exception as e:
            return {"error": f"Payload generation failed: {str(e)}"}

    @mcp.tool()
    def list_jobs(self) -> Dict[str, Any]:
        """List all active jobs"""
        try:
            jobs = self.client.jobs.list
            return {
                "job_count": len(jobs),
                "jobs": jobs
            }
        except Exception as e:
            return {"error": f"Failed to list jobs: {str(e)}"}

    @mcp.tool()
    def stop_job(self, job_id: str) -> Dict[str, Any]:
        """Stop a specific job"""
        try:
            result = self.client.jobs.stop(job_id)
            return {
                "job_id": job_id,
                "stopped": result
            }
        except Exception as e:
            return {"error": f"Failed to stop job {job_id}: {str(e)}"}

# Initialize the Metasploit manager with your credentials
# Make sure msfrpcd is running: msfrpcd -P your_password -S -a 127.0.0.1 -p 55553
msf_manager = MetasploitManager(password='myName')  # Use your actual password

if __name__ == "__main__":
    mcp.run(transport='sse', port=9000)

