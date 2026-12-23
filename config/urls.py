from django.urls import path
from analysisapp.views import index,health
urlpatterns=[path('',index,name='home'),path('health/',health,name='health')]
