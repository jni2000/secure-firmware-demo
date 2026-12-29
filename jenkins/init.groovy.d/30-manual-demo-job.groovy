// Bootstrap only the fixed, synthetic demo job. Never alter Jenkins security settings.
import jenkins.model.Jenkins
import org.jenkinsci.plugins.workflow.job.WorkflowJob
import org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition
import hudson.model.ParametersDefinitionProperty
import hudson.model.StringParameterDefinition
import hudson.model.BooleanParameterDefinition
import hudson.model.ChoiceParameterDefinition

def controller = Jenkins.get()
def name = 'secure-firmware-manual-demo'
if (controller.getItem(name) == null) {
    def job = controller.createProject(WorkflowJob, name)
    job.setDescription('Local secure firmware demonstration. Real Jenkins orchestration, simulated vendor steps.')
    job.setDefinition(new CpsFlowDefinition(new File('/opt/firmware/Jenkinsfile.demo').getText('UTF-8'), true))
    job.addProperty(new ParametersDefinitionProperty([
        new StringParameterDefinition('REPOSITORY', 'demo/secure-firmware', 'Display-only repository'),
        new StringParameterDefinition('BRANCH', 'main', 'Display-only branch'),
        new StringParameterDefinition('COMMIT_SHA', '', 'SHA of manually pushed commit'),
        new BooleanParameterDefinition('SIGN_REPORT', true, 'Sign scan report in simulation'),
        new StringParameterDefinition('APPROVER', '', 'Authorized Jenkins user/group'),
        new ChoiceParameterDefinition('SCENARIO', ['normal','high','api-error'] as String[], 'Simulated scenario')
    ]))
    job.save()
    println('Created local secure-firmware-manual-demo pipeline job.')
} else {
    println('Preserving existing secure-firmware-manual-demo job.')
}
