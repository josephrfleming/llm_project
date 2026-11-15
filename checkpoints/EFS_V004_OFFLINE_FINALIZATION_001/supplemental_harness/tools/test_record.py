"""One terminal outcome per executed unittest method; subtests remain linked.

Class/module setup failures are separately identified, not invented methods.
"""
import unittest

class MethodResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.method_rows=[]
        self.subtest_rows=[]
        self.suite_outcomes=[]
        self._active={}

    def startTest(self, test):
        super().startTest(test)
        row={'id':test.id(), 'outcome':'PASS', 'subtest_failures':0, 'subtest_errors':0}
        self.method_rows.append(row)
        self._active[id(test)]=row

    def mark(self, test, outcome, **extra):
        row=self._active.get(id(test))
        if row is None:
            self.suite_outcomes.append({'id':test.id(), 'outcome':outcome, **extra})
            return
        rank={'PASS':0,'XFAIL':1,'SKIP':2,'XPASS':3,'FAIL':4,'ERROR':5}
        if rank[outcome] >= rank[row['outcome']]:row['outcome']=outcome
        row.update(extra)

    def addSuccess(self,test):
        super().addSuccess(test)
        # Do not overwrite an earlier failed subtest.

    def addFailure(self,test,err):
        super().addFailure(test,err);self.mark(test,'FAIL')

    def addError(self,test,err):
        super().addError(test,err);self.mark(test,'ERROR')

    def addSkip(self,test,reason):
        super().addSkip(test,reason)
        parent=getattr(test,'test_case',test)
        if parent is not test:self.subtest_rows.append({'parent_id':parent.id(),'id':test.id(),'outcome':'SKIP'})
        self.mark(parent,'SKIP',reason=str(reason)[:512])

    def addExpectedFailure(self,test,err):
        super().addExpectedFailure(test,err);self.mark(test,'XFAIL')

    def addUnexpectedSuccess(self,test):
        super().addUnexpectedSuccess(test);self.mark(test,'XPASS')

    def addSubTest(self,test,subtest,err):
        super().addSubTest(test,subtest,err)
        kind='PASS' if err is None else ('FAIL' if issubclass(err[0],test.failureException) else 'ERROR')
        self.subtest_rows.append({'parent_id':test.id(),'id':subtest.id(), 'outcome':kind})
        if err is not None:
            self.mark(test,kind)
            row=self._active.get(id(test))
            if row is not None:row['subtest_failures' if kind=='FAIL' else 'subtest_errors']+=1

    def stopTest(self,test):
        super().stopTest(test)
        self._active.pop(id(test),None)

    def accounting(self):
        return {'tests_run':self.testsRun,'outcomes':self.method_rows,
            'failures':len(self.failures),'errors':len(self.errors),'skipped':len(self.skipped),
            'failure_entries':len(self.failures),'error_entries':len(self.errors),
            'failed_methods':sum(r['outcome']=='FAIL' for r in self.method_rows),
            'errored_methods':sum(r['outcome']=='ERROR' for r in self.method_rows),
            'subtests':self.subtest_rows,'suite_outcomes':self.suite_outcomes,
            'method_rows_reconciled':len(self.method_rows)==self.testsRun,
            'unique_method_ids':len({r['id'] for r in self.method_rows})==len(self.method_rows)}
