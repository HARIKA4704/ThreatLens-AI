# Upload to GitHub
Create an empty repository on github.com first (no README, licence or .gitignore), then:
```powershell
git add .
git status            # confirm .env, *.db and dataset CSV files are NOT listed
git commit -m "Describe your change"
git remote add origin https://github.com/<your-username>/<your-repository>.git   # first time only
git push -u origin main
```
Never commit `.env`. The trained model is about 55 MB: GitHub shows a size warning but accepts it (the limit is 100 MB).
