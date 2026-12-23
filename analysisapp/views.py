from django.shortcuts import render
from django.http import JsonResponse
from django.views.decorators.http import require_http_methods
from .forms import DemoForm
from .ml import study,predict
def health(request): return JsonResponse({'status':'ok'})
@require_http_methods(['GET','POST'])
def index(request):
    form=DemoForm(request.POST if request.method=='POST' else None)
    _,winner,scores,counts=study()
    result=predict(form.features()) if request.method=='POST' and form.is_valid() else None
    context=dict(form=form,result=result,winner=winner,scores=scores,counts=counts,
        instructions='Enter a website address. This tool analyzes its text only and never visits it.',
        result_title='Higher synthetic risk' if result and result['label'] else 'Lower synthetic risk',
        result_explanation='The model estimates resemblance to generated suspicious patterns; it cannot certify a site as safe.',
        warning='Do not open unknown links based on this result. Verify the sender and website independently. Never submit private URL tokens.',
        steps=['Extract structural URL features locally.','Compare baseline, logistic regression and random forest using synthetic labels.','Display the selected model score.'],
        limitations=['No real phishing or reputation dataset is included.','The model does not inspect page content, DNS, redirects or live reputation.','A lower score does not mean a link is safe.','Real-world evaluation requires independently labelled datasets and careful testing.'])
    return render(request,'index.html',context)
