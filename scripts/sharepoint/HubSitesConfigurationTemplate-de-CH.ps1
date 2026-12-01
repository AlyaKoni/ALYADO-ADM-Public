#Requires -Version 2

<#
    Copyright (c) Alya Consulting, 2019-2026

    This file is part of the Alya Base Configuration.
    https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration
    The Alya Base Configuration is free software: you can redistribute it
    and/or modify it under the terms of the GNU General Public License as
    published by the Free Software Foundation, either version 3 of the
    License, or (at your option) any later version.
    Alya Base Configuration is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of 
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General
    Public License for more details: https://www.gnu.org/licenses/gpl-3.0.txt

    Diese Datei ist Teil der Alya Basis Konfiguration.
    https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration
    Die Alya Basis Konfiguration ist eine Freie Software: Sie können sie unter den
    Bedingungen der GNU General Public License, wie von der Free Software
    Foundation, Version 3 der Lizenz oder (nach Ihrer Wahl) jeder neueren
    veröffentlichten Version, weiter verteilen und/oder modifizieren.
    Die Alya Basis Konfiguration wird in der Hoffnung, dass sie nützlich sein wird,
    aber OHNE JEDE GEWÄHRLEISTUNG, bereitgestellt; sogar ohne die implizite
    Gewährleistung der MARKTFÄHIGKEIT oder EIGNUNG FUER EINEN BESTIMMTEN ZWECK.
    Siehe die GNU General Public License fuer weitere Details:
    https://www.gnu.org/licenses/gpl-3.0.txt


#>

<#
.SYNOPSIS
Defines configuration templates and hub site definitions for SharePoint Online hub sites in the de-CH region.

.DESCRIPTION
The HubSitesConfigurationTemplate-de-CH.ps1 script provides a set of configuration templates, site scripts, and homepage templates for different types of SharePoint Online hub sites such as administrative, collaboration, and customer/partner sites. It sets constants like prefixes and default site designs, defines PowerShell here-strings containing JSON and XML templates for site provisioning, and configures key attributes such as themes, site scripts, branding, and hub site metadata. The script is intended to be used as part of the Alya Base Configuration automation for deploying standard SharePoint Online environments.

.INPUTS
None. All configuration values are derived from global variables or constants defined in the script or the Alya Base Configuration environment.

.OUTPUTS
This script does not generate output directly. It prepares configuration objects and templates that are used by other provisioning scripts in the Alya Base Configuration.

.EXAMPLE
PS> .\HubSitesConfigurationTemplate-de-CH.ps1

.NOTES
Copyright          : (c) Alya Consulting, 2019-2026
Author             : Konrad Brunner
License            : GNU General Public License v3.0 or later (https://www.gnu.org/licenses/gpl-3.0.txt)
Base Configuration : https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration.
#>

# Constants
$prefix = "$($AlyaCompanyNameShortM365.ToUpper())SP"
$ThemeName = "$($AlyaCompanyNameShortM365.ToUpper())SP Default Theme"
$defaultSiteScript = @"
{
  "`$schema": "https://developer.microsoft.com/json-schemas/sp/site-design-script-actions.schema.json",
  "actions": [
    {
      "verb": "applyTheme",
      "themeName": "$themeName"
    },
    {
      "verb": "setRegionalSettings",
      "timeZone": 4,
      "locale": 2055,
      "sortOrder": 25,
      "hourFormat": "24"
    }
  ],
  "bindata": {},
  "version": 1
}
"@ #https://www.sitedesigner.io/#/
#TODO locale and timeZone from config
$defaultSubSiteScript = @"
{
  "`$schema": "https://developer.microsoft.com/json-schemas/sp/site-design-script-actions.schema.json",
  "actions": [
    {
      "verb": "applyTheme",
      "themeName": "$themeName"
    },
    {
      "verb": "setRegionalSettings",
      "timeZone": 4,
      "locale": 2055,
      "sortOrder": 25,
      "hourFormat": "24"
    },
    {
      "verb": "joinHubSite",
      "hubSiteId": "##HUBSITEID##",
      "name": "##HUBSITENAME##"
    }
  ],
  "bindata": {},
  "version": 1
}
"@ #https://www.sitedesigner.io/#/
$cusSubSiteScript = @"
{
  "`$schema": "https://developer.microsoft.com/json-schemas/sp/site-design-script-actions.schema.json",
  "actions": [
    {
      "verb": "applyTheme",
      "themeName": "$themeName"
    },
    {
      "verb": "setRegionalSettings",
      "timeZone": 4,
      "locale": 2055,
      "sortOrder": 25,
      "hourFormat": "24"
    },
    {
      "verb": "createSPList",
      "listName": "Projekte",
      "templateType": 100,
      "addNavLink": true,
      "subactions": [
        {
          "verb": "addSPFieldXml",
          "schemaXml": "<Field Description=\"Name des Projekts\" DisplayName=\"Projektname\" Required=\"TRUE\" Type=\"Text\" Name=\"Title\" SourceID=\"http://schemas.microsoft.com/sharepoint/v3\" StaticName=\"Title\" FromBaseType=\"TRUE\" ShowInNewForm=\"TRUE\" ShowInEditForm=\"TRUE\" />",
          "addToDefaultView": true
        },
        {
          "displayName": "Referenz",
          "internalName": "Referenz",
          "isRequired": false,
          "addToDefaultView": true,
          "fieldType": "Text",
          "enforceUnique": false,
          "verb": "addSPField"
        },
        {
          "displayName": "Bemerkungen",
          "internalName": "Bemerkungen",
          "isRequired": false,
          "addToDefaultView": false,
          "fieldType": "Note",
          "enforceUnique": false,
          "verb": "addSPField"
        },
        {
          "verb": "setDescription",
          "description": "Liste der Projekte"
        },
        {
          "verb": "setTitle",
          "title": "Projekte"
        }
      ]
    },
    {
      "verb": "createSPList",
      "listName": "Zeiterfassung",
      "addNavLink": true,
      "templateType": 100,
      "subactions": [
        {
          "verb": "addSPFieldXml",
          "schemaXml": "<Field Description=\"Beschreibung des Aufwandes\" DisplayName=\"Beschreibung\" Required=\"TRUE\" Type=\"Text\" Name=\"Title\" SourceID=\"http://schemas.microsoft.com/sharepoint/v3\" StaticName=\"Title\" FromBaseType=\"TRUE\" ShowInNewForm=\"TRUE\" ShowInEditForm=\"TRUE\" />",
          "addToDefaultView": true
        },
        {
          "verb": "addSPLookupFieldXml",
          "schemaXml": "<Field Description=\"Auf das zu buchende Projekt\" Type=\"Lookup\" DisplayName=\"Projekt\" Required=\"TRUE\" EnforceUniqueValues=\"FALSE\" ShowField=\"Title\" UnlimitedLengthInDocumentLibrary=\"FALSE\" RelationshipDeleteBehavior=\"None\" ID=\"{5ea49afa-f77e-11ea-adc1-0242ac120002}\" StaticName=\"Projekt\" Name=\"Projekt\" />",
          "addToDefaultView": true,
          "targetListName": "Projekte"
        },
        {
          "verb": "addSPFieldXml",
          "schemaXml": "<Field Description=\"Datum der Dienstleistung\" DisplayName=\"Datum\" FriendlyDisplayFormat=\"Disabled\" Format=\"DateOnly\" Name=\"Datum\" Required=\"TRUE\" Title=\"Datum\" Type=\"DateTime\" ID=\"{7c6830e2-3fff-4ecc-b277-7fcfdf53579b}\" StaticName=\"Datum\"><Default>[today]</Default></Field>",
          "addToDefaultView": true
        },
        {
          "verb": "addSPFieldXml",
          "schemaXml": "<Field Decimals=\"2\" Description=\"Aufwand in Stunden\" DisplayName=\"Aufwand\" Format=\"Dropdown\" Min=\"0\" Name=\"Aufwand\" Percentage=\"FALSE\" Required=\"TRUE\" Title=\"Aufwand\" Type=\"Number\" ID=\"{099f6e16-46d1-4936-9645-6e0fc91cccfb}\" StaticName=\"Aufwand\" />",
          "addToDefaultView": true
        },
        {
          "verb": "addSPFieldXml",
          "schemaXml": "<Field Description=\"Ort der Leistungserbringung\" Type=\"Choice\" DisplayName=\"Ort\" Required=\"TRUE\" Format=\"Dropdown\" StaticName=\"Ort\" Name=\"Ort\" ID=\"{71638146-62b0-495b-9dce-f9f11a90d86a}\"><Default>Remote</Default><CHOICES><CHOICE>Remote</CHOICE><CHOICE>OnSite</CHOICE></CHOICES></Field>",
          "addToDefaultView": true
        },
        {
          "verb": "addSPFieldXml",
          "schemaXml": "<Field Decimals=\"2\" Description=\"Reisezeit zum Kunden\" DisplayName=\"Fahrzeit\" Format=\"Dropdown\" Min=\"0\" Name=\"Fahrzeit\" Percentage=\"FALSE\" Required=\"FALSE\" Title=\"Fahrzeit\" Type=\"Number\" ID=\"{1be037a2-c97e-49ff-913c-4d8a9c5c73bc}\" StaticName=\"Fahrzeit\" />",
          "addToDefaultView": true
        },
        {
          "verb": "addSPFieldXml",
          "schemaXml": "<Field Description=\"Gibt an, ob die Leistung bereits verrechnet wurde\" DisplayName=\"Verrechnet\" Format=\"Dropdown\" Name=\"Verrechnet\" Title=\"Verrechnet\" Type=\"Boolean\" ID=\"{7ed723dc-b331-4119-a158-1ce8c02684b5}\" StaticName=\"Verrechnet\"><Default>0</Default></Field>",
          "addToDefaultView": true
        },
        {
          "verb": "setDescription",
          "description": "Erfasste Aufwände für ein Projekt"
        },
        {
          "verb": "setTitle",
          "title": "Zeiterfassung"
        }
      ]
    },
    {
      "verb": "joinHubSite",
      "hubSiteId": "##HUBSITEID##",
      "name": "##HUBSITENAME##"
    }
  ],
  "bindata": {},
  "version": 1
}
"@ #https://www.sitedesigner.io/#/
#TODO locale and timeZone from config
$prtSubSiteScript = @"
{
  "`$schema": "https://developer.microsoft.com/json-schemas/sp/site-design-script-actions.schema.json",
  "actions": [
    {
      "verb": "applyTheme",
      "themeName": "$themeName"
    },
    {
      "verb": "setRegionalSettings",
      "timeZone": 4,
      "locale": 2055,
      "sortOrder": 25,
      "hourFormat": "24"
    },
    {
      "verb": "createSPList",
      "listName": "Kunden",
      "templateType": 100,
      "addNavLink": true,
      "subactions": [
        {
          "displayName": "Kundenname",
          "internalName": "Title",
          "isRequired": false,
          "addToDefaultView": false,
          "fieldType": "Text",
          "enforceUnique": true,
          "verb": "addSPField"
        },
        {
          "displayName": "Bemerkungen",
          "internalName": "Bemerkungen",
          "isRequired": false,
          "addToDefaultView": false,
          "fieldType": "Note",
          "enforceUnique": false,
          "verb": "addSPField"
        },
        {
          "verb": "setDescription",
          "description": "Liste der Kunden"
        },
        {
          "verb": "setTitle",
          "title": "Kunden"
        }
      ]
    },
    {
      "verb": "createSPList",
      "listName": "Projekte",
      "templateType": 100,
      "addNavLink": true,
      "subactions": [
        {
          "verb": "addSPFieldXml",
          "schemaXml": "<Field Description=\"Name des Projekts\" DisplayName=\"Projektname\" Required=\"TRUE\" Type=\"Text\" Name=\"Title\" SourceID=\"http://schemas.microsoft.com/sharepoint/v3\" StaticName=\"Title\" FromBaseType=\"TRUE\" ShowInNewForm=\"TRUE\" ShowInEditForm=\"TRUE\" />",
          "addToDefaultView": true
        },
        {
          "schemaXml": "<Field Type=\"Lookup\" DisplayName=\"Kunde\" Required=\"TRUE\" EnforceUniqueValues=\"FALSE\" ShowField=\"Title\" UnlimitedLengthInDocumentLibrary=\"FALSE\" RelationshipDeleteBehavior=\"None\" ID=\"{5ea49afa-f77e-11ea-adc1-0242ac120003}\" StaticName=\"Kunde\" Name=\"Kunde\" />",
          "addToDefaultView": true,
          "targetListName": "Kunden",
          "verb": "addSPLookupFieldXml"
        },
        {
          "displayName": "Referenz",
          "internalName": "Referenz",
          "isRequired": false,
          "addToDefaultView": true,
          "fieldType": "Text",
          "enforceUnique": false,
          "verb": "addSPField"
        },
        {
          "displayName": "Bemerkungen",
          "internalName": "Bemerkungen",
          "isRequired": false,
          "addToDefaultView": false,
          "fieldType": "Note",
          "enforceUnique": false,
          "verb": "addSPField"
        },
        {
          "verb": "setDescription",
          "description": "Liste der Projekte"
        },
        {
          "verb": "setTitle",
          "title": "Projekte"
        }
      ]
    },
    {
      "verb": "createSPList",
      "listName": "Zeiterfassung",
      "addNavLink": true,
      "templateType": 100,
      "subactions": [
        {
          "verb": "addSPFieldXml",
          "schemaXml": "<Field Description=\"Beschreibung des Aufwandes\" DisplayName=\"Beschreibung\" Required=\"TRUE\" Type=\"Text\" Name=\"Title\" SourceID=\"http://schemas.microsoft.com/sharepoint/v3\" StaticName=\"Title\" FromBaseType=\"TRUE\" ShowInNewForm=\"TRUE\" ShowInEditForm=\"TRUE\" />",
          "addToDefaultView": true
        },
        {
          "verb": "addSPLookupFieldXml",
          "schemaXml": "<Field Description=\"Auf das zu buchende Projekt\" Type=\"Lookup\" DisplayName=\"Projekt\" Required=\"TRUE\" EnforceUniqueValues=\"FALSE\" ShowField=\"Title\" UnlimitedLengthInDocumentLibrary=\"FALSE\" RelationshipDeleteBehavior=\"None\" ID=\"{5ea49afa-f77e-11ea-adc1-0242ac120002}\" StaticName=\"Projekt\" Name=\"Projekt\" />",
          "addToDefaultView": true,
          "targetListName": "Projekte"
        },
        {
          "verb": "addSPFieldXml",
          "schemaXml": "<Field Description=\"Datum der Dienstleistung\" DisplayName=\"Datum\" FriendlyDisplayFormat=\"Disabled\" Format=\"DateOnly\" Name=\"Datum\" Required=\"TRUE\" Title=\"Datum\" Type=\"DateTime\" ID=\"{7c6830e2-3fff-4ecc-b277-7fcfdf53579b}\" StaticName=\"Datum\"><Default>[today]</Default></Field>",
          "addToDefaultView": true
        },
        {
          "verb": "addSPFieldXml",
          "schemaXml": "<Field Decimals=\"2\" Description=\"Aufwand in Stunden\" DisplayName=\"Aufwand\" Format=\"Dropdown\" Min=\"0\" Name=\"Aufwand\" Percentage=\"FALSE\" Required=\"TRUE\" Title=\"Aufwand\" Type=\"Number\" ID=\"{099f6e16-46d1-4936-9645-6e0fc91cccfb}\" StaticName=\"Aufwand\" />",
          "addToDefaultView": true
        },
        {
          "verb": "addSPFieldXml",
          "schemaXml": "<Field Description=\"Ort der Leistungserbringung\" Type=\"Choice\" DisplayName=\"Ort\" Required=\"TRUE\" Format=\"Dropdown\" StaticName=\"Ort\" Name=\"Ort\" ID=\"{71638146-62b0-495b-9dce-f9f11a90d86a}\"><Default>Remote</Default><CHOICES><CHOICE>Remote</CHOICE><CHOICE>OnSite</CHOICE></CHOICES></Field>",
          "addToDefaultView": true
        },
        {
          "verb": "addSPFieldXml",
          "schemaXml": "<Field Decimals=\"2\" Description=\"Reisezeit zum Kunden\" DisplayName=\"Fahrzeit\" Format=\"Dropdown\" Min=\"0\" Name=\"Fahrzeit\" Percentage=\"FALSE\" Required=\"FALSE\" Title=\"Fahrzeit\" Type=\"Number\" ID=\"{1be037a2-c97e-49ff-913c-4d8a9c5c73bc}\" StaticName=\"Fahrzeit\" />",
          "addToDefaultView": true
        },
        {
          "verb": "addSPFieldXml",
          "schemaXml": "<Field Description=\"Gibt an, ob die Leistung bereits verrechnet wurde\" DisplayName=\"Verrechnet\" Format=\"Dropdown\" Name=\"Verrechnet\" Title=\"Verrechnet\" Type=\"Boolean\" ID=\"{7ed723dc-b331-4119-a158-1ce8c02684b5}\" StaticName=\"Verrechnet\"><Default>0</Default></Field>",
          "addToDefaultView": true
        },
        {
          "verb": "setDescription",
          "description": "Erfasste Aufwände für ein Projekt"
        },
        {
          "verb": "setTitle",
          "title": "Zeiterfassung"
        }
      ]
    },
    {
      "verb": "joinHubSite",
      "hubSiteId": "##HUBSITEID##",
      "name": "##HUBSITENAME##"
    }
  ],
  "bindata": {},
  "version": 1
}
"@ #https://www.sitedesigner.io/#/
$homePageTemplateGenHubTeamSite = @"
<pnp:Provisioning xmlns:pnp="http://schemas.dev.office.com/PnP/2020/02/ProvisioningSchema">
  <pnp:Preferences Generator="OfficeDevPnP.Core, Version=3.22.2006.2, Culture=neutral, PublicKeyToken=5e633289e95c321a" />
  <pnp:Templates ID="CONTAINER-TEMPLATE-A2BA1813C436408E9D627E9700B0CBE6">
    <pnp:ProvisioningTemplate ID="TEMPLATE-A2BA1813C436408E9D627E9700B0CBE6" Version="0" Scope="Undefined">
      <pnp:ClientSidePages>
        <pnp:ClientSidePage PromoteAsNewsArticle="false" PromoteAsTemplate="false" Overwrite="true" Layout="Home" EnableComments="false" Title="Homepage" ThumbnailUrl="" PageName="Home.aspx">
          <pnp:Header Type="Default" LayoutType="FullWidthImage" TextAlignment="Center" ShowTopicHeader="false" ShowPublishDate="false" TopicHeader="" AlternativeText="" Authors="" AuthorByLineId="-1" />
          <pnp:Sections>
            <pnp:Section Order="1" Type="TwoColumnLeft">
              <pnp:Controls>
                <pnp:CanvasControl WebPartType="QuickLinks" JsonControlData="{&quot;id&quot;: &quot;c70391ea-0b10-4ee9-b2b4-006d3fcad0cd&quot;, 
				
					&quot;instanceId&quot;: &quot;418ba70b-4cf7-410a-a5fd-ea38386915ac&quot;, 
					&quot;title&quot;: &quot;Quick links&quot;, 
					&quot;description&quot;: &quot;&quot;, 
					&quot;dataVersion&quot;: &quot;2.2&quot;, 
					&quot;properties&quot;:{&quot;items&quot;:[],
					&quot;isMigrated&quot;:true,&quot;layoutId&quot;:&quot;Button&quot;,
					&quot;shouldShowThumbnail&quot;:true,
					&quot;hideWebPartWhenEmpty&quot;:true,
					&quot;dataProviderId&quot;:&quot;QuickLinks&quot;,
					&quot;listLayoutOptions&quot;:{&quot;showDescription&quot;:false,
					&quot;showIcon&quot;:true},
					&quot;buttonLayoutOptions&quot;:{&quot;showDescription&quot;:false,
					&quot;buttonTreatment&quot;:2,&quot;iconPositionType&quot;:2,
					&quot;textAlignmentVertical&quot;:2,
					&quot;textAlignmentHorizontal&quot;:2,
					&quot;linesOfText&quot;:2},
					&quot;waffleLayoutOptions&quot;:{&quot;iconSize&quot;:1,
					&quot;onlyShowThumbnail&quot;:false},
					&quot;webId&quot;:&quot;{siteid}&quot;,
					&quot;siteId&quot;:&quot;{sitecollectionid}&quot;,
					&quot;pane_link_button&quot;:0,
					&quot;imageWidth&quot;:100}, 
					&quot;serverProcessedContent&quot;:{&quot;htmlStrings&quot;:{},
					&quot;searchablePlainTexts&quot;:{
					
						&quot;title&quot;:&quot;Featured&quot;,
						&quot;items[0].title&quot;:&quot;Support&quot;
						
					},
					&quot;imageSources&quot;:{},
					&quot;links&quot;:{
					
						&quot;baseUrl&quot;:&quot;{hosturl}{site}&quot;,
						&quot;items[0].sourceItem.url&quot;:&quot;$($AlyaSupportUrl)&quot;
						
					},
					&quot;componentDependencies&quot;:{&quot;layoutComponentId&quot;:&quot;706e33c8-af37-4e7b-9d22-6e5694d92a6f&quot;}}, 
					&quot;dynamicDataPaths&quot;: {}, 
					&quot;dynamicDataValues&quot;: {}}" ControlId="c70391ea-0b10-4ee9-b2b4-006d3fcad0cd" Order="1" Column="1" />
                
				<pnp:CanvasControl WebPartType="ContentRollup" JsonControlData="{
				
					&quot;id&quot;: &quot;daf0b71c-6de8-4ef7-b511-faae7c388708&quot;, 
					&quot;instanceId&quot;: &quot;1d62f704-40f0-47e7-be5a-4f7e56be06a0&quot;, 
					&quot;title&quot;: &quot;Highlighted content&quot;, &quot;description&quot;: &quot;Dynamically display content based on location, type, and filtering&quot;, &quot;dataVersion&quot;: &quot;2.4&quot;, 
					&quot;properties&quot;: {&quot;displayMaps&quot;:{&quot;1&quot;:{&quot;headingText&quot;:{&quot;sources&quot;:[&quot;SiteTitle&quot;]},
					&quot;headingUrl&quot;:{&quot;sources&quot;:[&quot;SPWebUrl&quot;]},
					&quot;title&quot;:{&quot;sources&quot;:[&quot;UserName&quot;,
					&quot;Title&quot;]},
					&quot;personImageUrl&quot;:{&quot;sources&quot;:[&quot;ProfileImageSrc&quot;]},
					&quot;name&quot;:{&quot;sources&quot;:[&quot;Name&quot;]},
					&quot;initials&quot;:{&quot;sources&quot;:[&quot;Initials&quot;]},
					&quot;itemUrl&quot;:{&quot;sources&quot;:[&quot;WebPath&quot;]},
					&quot;activity&quot;:{&quot;sources&quot;:[&quot;ModifiedDate&quot;]},
					&quot;previewUrl&quot;:{&quot;sources&quot;:[&quot;PreviewUrl&quot;,
					&quot;PictureThumbnailURL&quot;]},
					&quot;iconUrl&quot;:{&quot;sources&quot;:[&quot;IconUrl&quot;]},
					&quot;accentColor&quot;:{&quot;sources&quot;:[&quot;AccentColor&quot;]},
					&quot;cardType&quot;:{&quot;sources&quot;:[&quot;CardType&quot;]},
					&quot;tipActionLabel&quot;:{&quot;sources&quot;:[&quot;TipActionLabel&quot;]},
					&quot;tipActionButtonIcon&quot;:{&quot;sources&quot;:[&quot;TipActionButtonIcon&quot;]},
					&quot;className&quot;:{&quot;sources&quot;:[&quot;ClassName&quot;]}},
					&quot;2&quot;:{&quot;column1&quot;:{&quot;heading&quot;:&quot;&quot;,
					&quot;sources&quot;:[&quot;FileType&quot;],
					&quot;width&quot;:34},
					&quot;column2&quot;:{&quot;heading&quot;:&quot;Title&quot;,
					&quot;sources&quot;:[&quot;Title&quot;],
					&quot;linkUrls&quot;:[&quot;WebPath&quot;],
					&quot;width&quot;:250},
					&quot;column3&quot;:{&quot;heading&quot;:&quot;Modified&quot;,
					&quot;sources&quot;:[&quot;ModifiedDate&quot;],
					&quot;width&quot;:100},
					&quot;column4&quot;:{&quot;heading&quot;:&quot;Modified By&quot;,&quot;sources&quot;:[&quot;Name&quot;],
					&quot;width&quot;:150}},
					&quot;3&quot;:{&quot;id&quot;:{&quot;sources&quot;:[&quot;UniqueID&quot;]},
					&quot;edit&quot;:{&quot;sources&quot;:[&quot;edit&quot;]},
					&quot;DefaultEncodingURL&quot;:{&quot;sources&quot;:[&quot;DefaultEncodingURL&quot;]},
					&quot;FileExtension&quot;:{&quot;sources&quot;:[&quot;FileExtension&quot;]},
					&quot;FileType&quot;:{&quot;sources&quot;:[&quot;FileType&quot;]},
					&quot;Path&quot;:{&quot;sources&quot;:[&quot;Path&quot;]},
					&quot;PictureThumbnailURL&quot;:{&quot;sources&quot;:[&quot;PictureThumbnailURL&quot;]},
					&quot;PreviewUrl&quot;:{&quot;sources&quot;:[&quot;PreviewUrl&quot;]},
					&quot;SiteID&quot;:{&quot;sources&quot;:[&quot;SiteID&quot;]},
					&quot;SiteTitle&quot;:{&quot;sources&quot;:[&quot;SiteTitle&quot;]},
					&quot;Title&quot;:{&quot;sources&quot;:[&quot;Title&quot;]},
					&quot;UniqueID&quot;:{&quot;sources&quot;:[&quot;UniqueID&quot;]},
					&quot;WebId&quot;:{&quot;sources&quot;:[&quot;WebId&quot;]},
					&quot;WebPath&quot;:{&quot;sources&quot;:[&quot;WebPath&quot;]}},
					&quot;4&quot;:{&quot;headingText&quot;:{&quot;sources&quot;:[&quot;SiteTitle&quot;]},
					&quot;headingUrl&quot;:{&quot;sources&quot;:[&quot;SPWebUrl&quot;]},
					&quot;title&quot;:{&quot;sources&quot;:[&quot;UserName&quot;,
					&quot;Title&quot;]},
					&quot;personImageUrl&quot;:{&quot;sources&quot;:[&quot;ProfileImageSrc&quot;]},
					&quot;name&quot;:{&quot;sources&quot;:[&quot;Name&quot;]},
					&quot;initials&quot;:{&quot;sources&quot;:[&quot;Initials&quot;]},
					&quot;itemUrl&quot;:{&quot;sources&quot;:[&quot;WebPath&quot;]},
					&quot;activity&quot;:{&quot;sources&quot;:[&quot;ModifiedDate&quot;]},
					&quot;previewUrl&quot;:{&quot;sources&quot;:[&quot;PreviewUrl&quot;,&quot;PictureThumbnailURL&quot;]},
					&quot;iconUrl&quot;:{&quot;sources&quot;:[&quot;IconUrl&quot;]},
					&quot;accentColor&quot;:{&quot;sources&quot;:[&quot;AccentColor&quot;]},
					&quot;cardType&quot;:{&quot;sources&quot;:[&quot;CardType&quot;]},
					&quot;tipActionLabel&quot;:{&quot;sources&quot;:[&quot;TipActionLabel&quot;]},
					&quot;tipActionButtonIcon&quot;:{&quot;sources&quot;:[&quot;TipActionButtonIcon&quot;]},
					&quot;className&quot;:{&quot;sources&quot;:[&quot;ClassName&quot;]}}},
					&quot;query&quot;:{&quot;contentLocation&quot;:5,
					&quot;contentTypes&quot;:[1],
					&quot;sortType&quot;:4,&quot;filters&quot;:[{&quot;filterType&quot;:1,&quot;value&quot;:&quot;&quot;}],
					&quot;documentTypes&quot;:[99],
					&quot;advancedQueryText&quot;:&quot;contentclass:STS_Site &quot;,
					&quot;sortFieldMatchText&quot;:&quot;site&quot;,
					&quot;sortField&quot;:&quot;SPSiteURL&quot;},
					&quot;templateId&quot;:1,
					&quot;maxItemsPerPage&quot;:50,&quot;hideWebPartWhenEmpty&quot;:false,
					&quot;sites&quot;:[],
					&quot;queryMode&quot;:&quot;Advanced&quot;,
					&quot;layoutId&quot;:&quot;Card&quot;,
					&quot;dataProviderId&quot;:&quot;Search&quot;,
					&quot;webId&quot;:&quot;{siteid}&quot;,
					&quot;siteId&quot;:&quot;{sitecollectionid}&quot;}, 
					&quot;serverProcessedContent&quot;: {&quot;htmlStrings&quot;:{},
					&quot;searchablePlainTexts&quot;:{&quot;title&quot;:&quot;Alle Seiten / All Sites&quot;},
					&quot;imageSources&quot;:{},
					&quot;links&quot;:{&quot;baseUrl&quot;:&quot;{hosturl}{site}&quot;},
					&quot;componentDependencies&quot;:{&quot;layoutComponentId&quot;:&quot;62680648-d047-46ec-81e0-475ee78e482d&quot;}}, 
					&quot;dynamicDataPaths&quot;: {}, 
					&quot;dynamicDataValues&quot;: {}}" ControlId="daf0b71c-6de8-4ef7-b511-faae7c388708" Order="2" Column="1" />
					
				<pnp:CanvasControl WebPartType="News" JsonControlData="{&quot;id&quot;: &quot;8c88f208-6c77-4bdb-86a0-0c47b4316588&quot;, 
				
					&quot;instanceId&quot;: &quot;f7bfdec9-09c5-4fb6-bc97-3ba225d35ad4&quot;, 
					&quot;title&quot;: &quot;News&quot;, 
					&quot;description&quot;: &quot;&quot;, 
					&quot;dataVersion&quot;: &quot;1.11&quot;, 
					&quot;properties&quot;: {&quot;layoutId&quot;:&quot;FeaturedNews&quot;,
					&quot;dataProviderId&quot;:&quot;news&quot;,
					&quot;emptyStateHelpItemsCount&quot;:&quot;1&quot;,
					&quot;showChrome&quot;:true,&quot;carouselSettings&quot;:{&quot;autoplay&quot;:false,
					&quot;autoplaySpeed&quot;:5,
					&quot;dots&quot;:true,&quot;lazyLoad&quot;:true},
					&quot;showNewsMetadata&quot;:{&quot;showSocialActions&quot;:true,
					&quot;showAuthor&quot;:true,
					&quot;showDate&quot;:true},
					&quot;prefetchCount&quot;:4,
					&quot;filters&quot;:[{&quot;filterType&quot;:1,
					&quot;value&quot;:&quot;&quot;,
					&quot;values&quot;:[]}],
					&quot;newsDataSourceProp&quot;:2,
					&quot;newsSiteList&quot;:[],
					&quot;renderItemsSliderValue&quot;:4,
					&quot;webId&quot;:&quot;{siteid}&quot;,
					&quot;siteId&quot;:&quot;{sitecollectionid}&quot;,
					&quot;layoutComponentId&quot;:&quot;&quot;}, 
					&quot;serverProcessedContent&quot;: {&quot;htmlStrings&quot;:{},
					&quot;searchablePlainTexts&quot;:{},
					&quot;imageSources&quot;:{},
					&quot;links&quot;:{&quot;baseUrl&quot;:&quot;{hosturl}{site}&quot;}}, 
					&quot;dynamicDataPaths&quot;: {}, 
					&quot;dynamicDataValues&quot;: {}}" ControlId="8c88f208-6c77-4bdb-86a0-0c47b4316588" Order="1" Column="2" />
                
				<pnp:CanvasControl WebPartType="SiteActivity" JsonControlData="{&quot;id&quot;: &quot;eb95c819-ab8f-4689-bd03-0c2d65d47b1f&quot;, 
				
					&quot;instanceId&quot;: &quot;f2a8650b-5ea0-4ac2-9cde-56e0fd0279b0&quot;, 
					&quot;title&quot;: &quot;Site activity&quot;, 
					&quot;description&quot;: &quot;&quot;, 
					&quot;dataVersion&quot;: &quot;1.0&quot;, 
					&quot;properties&quot;: {&quot;maxItems&quot;:9}, 
					&quot;serverProcessedContent&quot;: {&quot;htmlStrings&quot;:{},
					&quot;searchablePlainTexts&quot;:{},
					&quot;imageSources&quot;:{},
					&quot;links&quot;:{}}, 
					&quot;dynamicDataPaths&quot;: {}, 
					&quot;dynamicDataValues&quot;: {}}" ControlId="eb95c819-ab8f-4689-bd03-0c2d65d47b1f" Order="2" Column="2" />
				
              </pnp:Controls>
            </pnp:Section>
          </pnp:Sections>
        </pnp:ClientSidePage>
      </pnp:ClientSidePages>
    </pnp:ProvisioningTemplate>
  </pnp:Templates>
</pnp:Provisioning>
"@
$homePageTemplateColHubTeamSite = @"
<pnp:Provisioning xmlns:pnp="http://schemas.dev.office.com/PnP/2020/02/ProvisioningSchema">
  <pnp:Preferences Generator="OfficeDevPnP.Core, Version=3.22.2006.2, Culture=neutral, PublicKeyToken=5e633289e95c321a" />
  <pnp:Templates ID="CONTAINER-TEMPLATE-3940765AA81744DB8C5DE0508525E2B9">
    <pnp:ProvisioningTemplate ID="TEMPLATE-3940765AA81744DB8C5DE0508525E2B9" Version="0" Scope="Undefined">
      <pnp:ClientSidePages>
        <pnp:ClientSidePage PromoteAsNewsArticle="false" PromoteAsTemplate="false" Overwrite="true" Layout="Home" EnableComments="false" Title="Homepage" ThumbnailUrl="" PageName="Home.aspx">
          <pnp:Header Type="Default" LayoutType="FullWidthImage" TextAlignment="Center" ShowTopicHeader="false" ShowPublishDate="false" TopicHeader="" AlternativeText="" Authors="" AuthorByLineId="-1" />
          <pnp:Sections>
            <pnp:Section Order="1" Type="TwoColumnLeft">
              <pnp:Controls>
			  
                <pnp:CanvasControl WebPartType="Text" ControlId="e99e59fa-fa55-4177-a21d-8e900060b080" Order="1" Column="1">
                  <pnp:CanvasControlProperties>
				  
                    <pnp:CanvasControlProperty Key="Text" Value="&lt;h2&gt;Willkommen auf der Informationsseite für Kunden und Partner der $($AlyaCompanyNameFull)&lt;/h2&gt;&lt;p&gt;Auf dieser Seite findest Du alle Informationen, die Dir von uns zur Verfügung gestellt werden.&amp;nbsp;&lt;/p&gt;" />
                  
				  </pnp:CanvasControlProperties>
                </pnp:CanvasControl>
				
                <pnp:CanvasControl WebPartType="Text" ControlId="3365c6c2-b36a-4618-aab8-77eec661df40" Order="2" Column="1">
                  <pnp:CanvasControlProperties>
				  
                    <pnp:CanvasControlProperty Key="Text" Value="&lt;h2&gt;Welcome to the information page for customers and partners of $($AlyaCompanyNameFull)&lt;/h2&gt;&lt;p&gt;On this page you will find all the information that we have made available to you.&amp;nbsp;&lt;/p&gt;" />
                  
				  </pnp:CanvasControlProperties>
                </pnp:CanvasControl>
				
                <pnp:CanvasControl WebPartType="ContentRollup" JsonControlData="{&quot;id&quot;: &quot;daf0b71c-6de8-4ef7-b511-faae7c388708&quot;, 
				
					&quot;instanceId&quot;: &quot;8b3a9561-b6d3-4298-bd5f-2090cf72c5c4&quot;, 
					&quot;title&quot;: &quot;Hervorgehobener Inhalt&quot;, 
					&quot;description&quot;: &quot;Dynamisches Anzeigen von Inhalten, basierend auf Ort, Typ und Filterung.&quot;, 
					&quot;dataVersion&quot;: &quot;2.4&quot;, 
					&quot;properties&quot;: {&quot;displayMaps&quot;:{&quot;1&quot;:{&quot;headingText&quot;:{&quot;sources&quot;:[&quot;SiteTitle&quot;]},
					&quot;headingUrl&quot;:{&quot;sources&quot;:[&quot;SPWebUrl&quot;]},
					&quot;title&quot;:{&quot;sources&quot;:[&quot;UserName&quot;,
					&quot;Title&quot;]},
					&quot;personImageUrl&quot;:{&quot;sources&quot;:[&quot;ProfileImageSrc&quot;]},
					&quot;name&quot;:{&quot;sources&quot;:[&quot;Name&quot;]},
					&quot;initials&quot;:{&quot;sources&quot;:[&quot;Initials&quot;]},
					&quot;itemUrl&quot;:{&quot;sources&quot;:[&quot;WebPath&quot;]},
					&quot;activity&quot;:{&quot;sources&quot;:[&quot;ModifiedDate&quot;]},
					&quot;previewUrl&quot;:{&quot;sources&quot;:[&quot;PreviewUrl&quot;,
					&quot;PictureThumbnailURL&quot;]},
					&quot;iconUrl&quot;:{&quot;sources&quot;:[&quot;IconUrl&quot;]},
					&quot;accentColor&quot;:{&quot;sources&quot;:[&quot;AccentColor&quot;]},
					&quot;cardType&quot;:{&quot;sources&quot;:[&quot;CardType&quot;]},
					&quot;tipActionLabel&quot;:{&quot;sources&quot;:[&quot;TipActionLabel&quot;]},
					&quot;tipActionButtonIcon&quot;:{&quot;sources&quot;:[&quot;TipActionButtonIcon&quot;]},
					&quot;className&quot;:{&quot;sources&quot;:[&quot;ClassName&quot;]}},
					&quot;2&quot;:{&quot;column1&quot;:{&quot;heading&quot;:&quot;&quot;,
					&quot;sources&quot;:[&quot;FileType&quot;],
					&quot;width&quot;:34},
					&quot;column2&quot;:{&quot;heading&quot;:&quot;Titel&quot;,
					&quot;sources&quot;:[&quot;Title&quot;],
					&quot;linkUrls&quot;:[&quot;WebPath&quot;],
					&quot;width&quot;:250},
					&quot;column3&quot;:{&quot;heading&quot;:&quot;Geändert&quot;,
					&quot;sources&quot;:[&quot;ModifiedDate&quot;],
					&quot;width&quot;:100},
					&quot;column4&quot;:{&quot;heading&quot;:&quot;Geändert von&quot;,
					&quot;sources&quot;:[&quot;Name&quot;],
					&quot;width&quot;:150}},
					&quot;3&quot;:{&quot;id&quot;:{&quot;sources&quot;:[&quot;UniqueID&quot;]},
					&quot;edit&quot;:{&quot;sources&quot;:[&quot;edit&quot;]},
					&quot;DefaultEncodingURL&quot;:{&quot;sources&quot;:[&quot;DefaultEncodingURL&quot;]},
					&quot;FileExtension&quot;:{&quot;sources&quot;:[&quot;FileExtension&quot;]},
					&quot;FileType&quot;:{&quot;sources&quot;:[&quot;FileType&quot;]},
					&quot;Path&quot;:{&quot;sources&quot;:[&quot;Path&quot;]},
					&quot;PictureThumbnailURL&quot;:{&quot;sources&quot;:[&quot;PictureThumbnailURL&quot;]},
					&quot;PreviewUrl&quot;:{&quot;sources&quot;:[&quot;PreviewUrl&quot;]},
					&quot;SiteID&quot;:{&quot;sources&quot;:[&quot;SiteID&quot;]},
					&quot;SiteTitle&quot;:{&quot;sources&quot;:[&quot;SiteTitle&quot;]},
					&quot;Title&quot;:{&quot;sources&quot;:[&quot;Title&quot;]},
					&quot;UniqueID&quot;:{&quot;sources&quot;:[&quot;UniqueID&quot;]},
					&quot;WebId&quot;:{&quot;sources&quot;:[&quot;WebId&quot;]},
					&quot;WebPath&quot;:{&quot;sources&quot;:[&quot;WebPath&quot;]}},
					&quot;4&quot;:{&quot;headingText&quot;:{&quot;sources&quot;:[&quot;SiteTitle&quot;]},
					&quot;headingUrl&quot;:{&quot;sources&quot;:[&quot;SPWebUrl&quot;]},
					&quot;title&quot;:{&quot;sources&quot;:[&quot;UserName&quot;,
					&quot;Title&quot;]},
					&quot;personImageUrl&quot;:{&quot;sources&quot;:[&quot;ProfileImageSrc&quot;]},
					&quot;name&quot;:{&quot;sources&quot;:[&quot;Name&quot;]},
					&quot;initials&quot;:{&quot;sources&quot;:[&quot;Initials&quot;]},
					&quot;itemUrl&quot;:{&quot;sources&quot;:[&quot;WebPath&quot;]},
					&quot;activity&quot;:{&quot;sources&quot;:[&quot;ModifiedDate&quot;]},
					&quot;previewUrl&quot;:{&quot;sources&quot;:[&quot;PreviewUrl&quot;,
					&quot;PictureThumbnailURL&quot;]},
					&quot;iconUrl&quot;:{&quot;sources&quot;:[&quot;IconUrl&quot;]},
					&quot;accentColor&quot;:{&quot;sources&quot;:[&quot;AccentColor&quot;]},
					&quot;cardType&quot;:{&quot;sources&quot;:[&quot;CardType&quot;]},
					&quot;tipActionLabel&quot;:{&quot;sources&quot;:[&quot;TipActionLabel&quot;]},
					&quot;tipActionButtonIcon&quot;:{&quot;sources&quot;:[&quot;TipActionButtonIcon&quot;]},
					&quot;className&quot;:{&quot;sources&quot;:[&quot;ClassName&quot;]}}},
					&quot;query&quot;:{&quot;contentLocation&quot;:3,
					&quot;contentTypes&quot;:[1],
					&quot;sortType&quot;:4,&quot;filters&quot;:[{&quot;filterType&quot;:1,
					&quot;value&quot;:&quot;&quot;}],
					&quot;documentTypes&quot;:[99],
					&quot;advancedQueryText&quot;:&quot;contentclass:STS_Site path:{hosturl}/sites/&quot;,
					&quot;sortFieldMatchText&quot;:&quot;Site&quot;,
					&quot;sortField&quot;:&quot;SPSiteURL&quot;},
					&quot;templateId&quot;:2,
					&quot;maxItemsPerPage&quot;:90,
					&quot;hideWebPartWhenEmpty&quot;:false,
					&quot;sites&quot;:[],&quot;queryMode&quot;:&quot;Advanced&quot;,
					&quot;layoutId&quot;:&quot;List&quot;,
					&quot;dataProviderId&quot;:&quot;Search&quot;,
					&quot;webId&quot;:&quot;{siteid}&quot;,&quot;siteId&quot;:&quot;{sitecollectionid}&quot;}, 
					&quot;serverProcessedContent&quot;: {&quot;htmlStrings&quot;:{},
					&quot;searchablePlainTexts&quot;:{&quot;title&quot;:&quot;Seiten / Sites&quot;},&quot;imageSources&quot;:{},
					&quot;links&quot;:{&quot;baseUrl&quot;:&quot;{hosturl}{site}&quot;},
					&quot;componentDependencies&quot;:{&quot;layoutComponentId&quot;:&quot;cea5863a-b857-46bb-aaf0-ae5f7cb447b6&quot;}}, 
					&quot;dynamicDataPaths&quot;: {}, 
					&quot;dynamicDataValues&quot;: {}}" ControlId="daf0b71c-6de8-4ef7-b511-faae7c388708" Order="3" Column="1" />
					
                <pnp:CanvasControl WebPartType="QuickLinks" JsonControlData="{&quot;id&quot;: &quot;c70391ea-0b10-4ee9-b2b4-006d3fcad0cd&quot;, 
				
					&quot;instanceId&quot;: &quot;418ba70b-4cf7-410a-a5fd-ea38386915ac&quot;, 
					&quot;title&quot;: &quot;Quicklinks&quot;, 
					&quot;description&quot;: &quot;&quot;, 
					&quot;dataVersion&quot;: &quot;2.2&quot;, 
					&quot;properties&quot;: {&quot;items&quot;:[],
					&quot;isMigrated&quot;:true,
					&quot;layoutId&quot;:&quot;List&quot;,
					&quot;shouldShowThumbnail&quot;:true,
					&quot;hideWebPartWhenEmpty&quot;:true,
					&quot;dataProviderId&quot;:&quot;QuickLinks&quot;,
					&quot;listLayoutOptions&quot;:{&quot;showDescription&quot;:false,&quot;showIcon&quot;:true},
					&quot;buttonLayoutOptions&quot;:{&quot;showDescription&quot;:false,
					&quot;buttonTreatment&quot;:2,
					&quot;iconPositionType&quot;:2,
					&quot;textAlignmentVertical&quot;:2,
					&quot;textAlignmentHorizontal&quot;:2,
					&quot;linesOfText&quot;:2},
					&quot;waffleLayoutOptions&quot;:{&quot;iconSize&quot;:1,
					&quot;onlyShowThumbnail&quot;:false},
					&quot;webId&quot;:&quot;{siteid}&quot;,
					&quot;siteId&quot;:&quot;{sitecollectionid}&quot;,
					&quot;pane_link_button&quot;:0}, 
					&quot;serverProcessedContent&quot;: {&quot;htmlStrings&quot;:{},
					&quot;searchablePlainTexts&quot;:{
					
						&quot;title&quot;:&quot;Quicklinks&quot;,
						&quot;items[0].title&quot;:&quot;Support&quot;
					
					},
					&quot;imageSources&quot;:{},
					&quot;links&quot;:{
					
						&quot;baseUrl&quot;:&quot;{hosturl}{site}&quot;,
						&quot;items[0].sourceItem.url&quot;:&quot;$($AlyaSupportUrl)&quot;
						
					},
					&quot;componentDependencies&quot;:{&quot;layoutComponentId&quot;:&quot;706e33c8-af37-4e7b-9d22-6e5694d92a6f&quot;}}, 
					&quot;dynamicDataPaths&quot;: {}, 
					&quot;dynamicDataValues&quot;: {}}" ControlId="c70391ea-0b10-4ee9-b2b4-006d3fcad0cd" Order="1" Column="2" />
					
                <pnp:CanvasControl WebPartType="News" JsonControlData="{&quot;id&quot;: &quot;8c88f208-6c77-4bdb-86a0-0c47b4316588&quot;, 
				
					&quot;instanceId&quot;: &quot;f7bfdec9-09c5-4fb6-bc97-3ba225d35ad4&quot;, 
					&quot;title&quot;: &quot;Neuigkeiten&quot;, 
					&quot;description&quot;: &quot;&quot;, 
					&quot;dataVersion&quot;: &quot;1.11&quot;, 
					&quot;properties&quot;: {&quot;layoutId&quot;:&quot;FeaturedNews&quot;,
					&quot;dataProviderId&quot;:&quot;news&quot;,
					&quot;emptyStateHelpItemsCount&quot;:&quot;1&quot;,
					&quot;showChrome&quot;:true,&quot;carouselSettings&quot;:{&quot;autoplay&quot;:false,&quot;autoplaySpeed&quot;:5,
					&quot;dots&quot;:true,
					&quot;lazyLoad&quot;:true},
					&quot;showNewsMetadata&quot;:{&quot;showSocialActions&quot;:true,
					&quot;showAuthor&quot;:true,
					&quot;showDate&quot;:true},
					&quot;prefetchCount&quot;:4,
					&quot;filters&quot;:[{&quot;filterType&quot;:1,
					&quot;value&quot;:&quot;&quot;,
					&quot;values&quot;:[]}],
					&quot;newsDataSourceProp&quot;:1,
					&quot;newsSiteList&quot;:[],
					&quot;renderItemsSliderValue&quot;:4,
					&quot;webId&quot;:&quot;{siteid}&quot;,
					&quot;siteId&quot;:&quot;{sitecollectionid}&quot;}, 
					&quot;serverProcessedContent&quot;: {&quot;htmlStrings&quot;:{},
					&quot;searchablePlainTexts&quot;:{},
					&quot;imageSources&quot;:{},
					&quot;links&quot;:{&quot;baseUrl&quot;:&quot;{hosturl}{site}&quot;},
					&quot;componentDependencies&quot;:{&quot;layoutComponentId&quot;:&quot;a2752e70-c076-41bf-a42e-1d955b449fbc&quot;}}, 
					&quot;dynamicDataPaths&quot;: {}, 
					&quot;dynamicDataValues&quot;: {}}" ControlId="8c88f208-6c77-4bdb-86a0-0c47b4316588" Order="2" Column="2" />
              
			  </pnp:Controls>
            </pnp:Section>
          </pnp:Sections>
        </pnp:ClientSidePage>
      </pnp:ClientSidePages>
    </pnp:ProvisioningTemplate>
  </pnp:Templates>
</pnp:Provisioning>
"@
$homePageTemplateRootTeamSite = @"
<pnp:Provisioning xmlns:pnp="http://schemas.dev.office.com/PnP/2020/02/ProvisioningSchema">
  <pnp:Preferences Generator="OfficeDevPnP.Core, Version=3.22.2006.2, Culture=neutral, PublicKeyToken=5e633289e95c321a" />
  <pnp:Templates ID="CONTAINER-TEMPLATE-63AB748351994E7FB87B89714DA92117">
    <pnp:ProvisioningTemplate ID="TEMPLATE-63AB748351994E7FB87B89714DA92117" Version="0" Scope="Undefined">
      <pnp:ClientSidePages>
        <pnp:ClientSidePage PromoteAsNewsArticle="false" PromoteAsTemplate="false" Overwrite="true" Layout="Home" EnableComments="false" Title="Homepage" ThumbnailUrl="" PageName="Home.aspx">
          <pnp:Header Type="Default" LayoutType="FullWidthImage" TextAlignment="Center" ShowTopicHeader="false" ShowPublishDate="false" TopicHeader="" AlternativeText="" Authors="" AuthorByLineId="-1" />
          <pnp:Sections>
            <pnp:Section Order="1" Type="OneColumn">
              <pnp:Controls>
			  
                <pnp:CanvasControl WebPartType="Text" ControlId="afca2a68-4c3c-418f-b19b-c4a1b519d99b" Order="1" Column="1">
                  <pnp:CanvasControlProperties>
				  
                    <pnp:CanvasControlProperty Key="Text" Value="&lt;h2&gt;Willkommen bei $($AlyaCompanyNameFull)&lt;/h2&gt;&lt;p&gt;Wir heissen Dich herzlich willkommen auf der SharePoint Seite von $($AlyaCompanyNameFull). Bitte wähle unten eine Option, um Deine Inhalte möglichst einfach zu finden.&lt;/p&gt;" />
                  
				  </pnp:CanvasControlProperties>
                </pnp:CanvasControl>
				
				<pnp:CanvasControl WebPartType="QuickLinks" JsonControlData="{&quot;id&quot;: &quot;c70391ea-0b10-4ee9-b2b4-006d3fcad0cd&quot;, 
					&quot;instanceId&quot;: &quot;ed34bbb9-73ee-43fb-8919-c0dbd312ed7d&quot;, 
					&quot;title&quot;: &quot;Quick links&quot;, 
					&quot;description&quot;: &quot;Add links to important documents and pages.&quot;, 
					&quot;dataVersion&quot;: &quot;2.2&quot;, 
					&quot;properties&quot;: {&quot;items&quot;:[{&quot;sourceItem&quot;:{&quot;itemType&quot;:2,
					&quot;fileExtension&quot;:&quot;&quot;,
					&quot;progId&quot;:&quot;&quot;},
					&quot;thumbnailType&quot;:2,&quot;id&quot;:2,
					&quot;description&quot;:&quot;&quot;,
					&quot;fabricReactIcon&quot;:{&quot;iconName&quot;:&quot;contact&quot;},
					&quot;altText&quot;:&quot;&quot;},
					{&quot;sourceItem&quot;:{&quot;itemType&quot;:2,
					&quot;fileExtension&quot;:&quot;&quot;,
					&quot;progId&quot;:&quot;&quot;},
					&quot;thumbnailType&quot;:2,&quot;id&quot;:1,
					&quot;description&quot;:&quot;&quot;,
					&quot;fabricReactIcon&quot;:{&quot;iconName&quot;:&quot;userwarning&quot;},
					&quot;altText&quot;:&quot;&quot;}],
					&quot;isMigrated&quot;:true,&quot;layoutId&quot;:&quot;Button&quot;,
					&quot;shouldShowThumbnail&quot;:true,
					&quot;buttonLayoutOptions&quot;:{&quot;showDescription&quot;:false,
					&quot;buttonTreatment&quot;:2,&quot;iconPositionType&quot;:2,
					&quot;textAlignmentVertical&quot;:2,
					&quot;textAlignmentHorizontal&quot;:2,&quot;linesOfText&quot;:2},
					&quot;listLayoutOptions&quot;:{&quot;showDescription&quot;:false,
					&quot;showIcon&quot;:true},
					&quot;waffleLayoutOptions&quot;:{&quot;iconSize&quot;:1,
					&quot;onlyShowThumbnail&quot;:false},
					&quot;hideWebPartWhenEmpty&quot;:true,
					&quot;dataProviderId&quot;:&quot;QuickLinks&quot;,
					&quot;webId&quot;:&quot;{siteid}&quot;,
					&quot;siteId&quot;:&quot;{sitecollectionid}&quot;,
					&quot;pane_link_button&quot;:0}, 
					&quot;serverProcessedContent&quot;: {&quot;htmlStrings&quot;:{},
					&quot;searchablePlainTexts&quot;:{&quot;title&quot;:&quot;Bitte wähle eine Option&quot;,
					&quot;items[0].title&quot;:&quot;Ich bin ein $($AlyaCompanyName) Mitarbeiter&quot;,&quot;items[1].title&quot;:&quot;Ich bin KEIN $($AlyaCompanyName) Mitarbeiter&quot;},
					&quot;imageSources&quot;:{&quot;items[1].rawPreviewImageUrl&quot;:&quot;{site}_api{site}v2.1{site}sites{site}alyaconsulting.sharepoint.com,0ea97c04-97f2-4c4b-9506-d823c3b6bd5a,d587f72d-9c8f-4de7-9d86-61c0a6912374{site}items{site}af646fff-dcb1-4cbd-8d5b-23b36dc6a23a{site}driveItem{site}thumbnails{site}0{site}c400x99999{site}content?preferNoRedirect=true&quot;},
					
					&quot;links&quot;:{&quot;baseUrl&quot;:&quot;{hosturl}&quot;,
						&quot;items[0].sourceItem.url&quot;:&quot;{hosturl}/_layouts/15/sharepoint.aspx&quot;,
						&quot;items[1].sourceItem.url&quot;:&quot;{hosturl}/sites/$($prefix)-COL-Hub&quot;},
					
					&quot;componentDependencies&quot;:{&quot;layoutComponentId&quot;:&quot;706e33c8-af37-4e7b-9d22-6e5694d92a6f&quot;}}, &quot;dynamicDataPaths&quot;: {}, 
					&quot;dynamicDataValues&quot;: {}}" ControlId="c70391ea-0b10-4ee9-b2b4-006d3fcad0cd" Order="2" Column="1" />
                
				<pnp:CanvasControl WebPartType="Text" ControlId="b5ba8bc7-de7a-4ffc-afeb-9ce950dbee6b" Order="3" Column="1">
                  <pnp:CanvasControlProperties>
				  
                    <pnp:CanvasControlProperty Key="Text" Value="&lt;h2&gt;Welcome to $($AlyaCompanyNameFull)&lt;/h2&gt;&lt;p&gt;We welcome you to the SharePoint site of $($AlyaCompanyNameFull). Please select an option below to find your content as easy as possible.&lt;/p&gt;" />
                  
				  </pnp:CanvasControlProperties>
                </pnp:CanvasControl>
				
                <pnp:CanvasControl WebPartType="QuickLinks" JsonControlData="{&quot;id&quot;: &quot;c70391ea-0b10-4ee9-b2b4-006d3fcad0cd&quot;, 
				
					&quot;instanceId&quot;: &quot;76bb7dd8-c956-4289-8ea8-b48c3f275d9c&quot;, 
					&quot;title&quot;: &quot;Quick links&quot;, 
					&quot;description&quot;: &quot;Add links to important documents and pages.&quot;, 
					&quot;dataVersion&quot;: &quot;2.2&quot;, &quot;properties&quot;: {&quot;items&quot;:[{&quot;sourceItem&quot;:{&quot;itemType&quot;:2,
					&quot;fileExtension&quot;:&quot;&quot;,
					&quot;progId&quot;:&quot;&quot;},
					&quot;thumbnailType&quot;:2,
					&quot;id&quot;:1,
					&quot;description&quot;:&quot;&quot;,
					&quot;fabricReactIcon&quot;:{&quot;iconName&quot;:&quot;contact&quot;},
					&quot;altText&quot;:&quot;&quot;},
					{&quot;sourceItem&quot;:{&quot;itemType&quot;:2,
					&quot;fileExtension&quot;:&quot;&quot;,
					&quot;progId&quot;:&quot;&quot;},
					&quot;thumbnailType&quot;:2,
					&quot;id&quot;:2,
					&quot;description&quot;:&quot;&quot;,
					&quot;fabricReactIcon&quot;:{&quot;iconName&quot;:&quot;userwarning&quot;},
					&quot;altText&quot;:&quot;&quot;}],
					&quot;isMigrated&quot;:true,
					&quot;layoutId&quot;:&quot;Button&quot;,
					&quot;shouldShowThumbnail&quot;:true,
					&quot;buttonLayoutOptions&quot;:{&quot;showDescription&quot;:false,&quot;buttonTreatment&quot;:2,
					&quot;iconPositionType&quot;:2,
					&quot;textAlignmentVertical&quot;:2,
					&quot;textAlignmentHorizontal&quot;:2,
					&quot;linesOfText&quot;:2},
					&quot;listLayoutOptions&quot;:{&quot;showDescription&quot;:false,
					&quot;showIcon&quot;:true},
					&quot;waffleLayoutOptions&quot;:{&quot;iconSize&quot;:1,
					&quot;onlyShowThumbnail&quot;:false},
					&quot;hideWebPartWhenEmpty&quot;:true,
					&quot;dataProviderId&quot;:&quot;QuickLinks&quot;,
					&quot;webId&quot;:&quot;{siteid}&quot;,
					&quot;siteId&quot;:&quot;{sitecollectionid}&quot;,
					&quot;pane_link_button&quot;:0}, 
					&quot;serverProcessedContent&quot;: {&quot;htmlStrings&quot;:{},
					
					&quot;searchablePlainTexts&quot;:{&quot;title&quot;:&quot;Please choose an option&quot;,
						&quot;items[0].title&quot;:&quot;I'm an $($AlyaCompanyName) employee&quot;,
						&quot;items[1].title&quot;:&quot;I'm NOT an $($AlyaCompanyName) employee&quot;},
					&quot;imageSources&quot;:{&quot;items[1].rawPreviewImageUrl&quot;:&quot;{site}_api{site}v2.1{site}sites{site}alyaconsulting.sharepoint.com,0ea97c04-97f2-4c4b-9506-d823c3b6bd5a,d587f72d-9c8f-4de7-9d86-61c0a6912374{site}items{site}af646fff-dcb1-4cbd-8d5b-23b36dc6a23a{site}driveItem{site}thumbnails{site}0{site}c400x99999{site}content?preferNoRedirect=true&quot;},
					
					&quot;links&quot;:{&quot;baseUrl&quot;:&quot;{hosturl}&quot;,
						&quot;items[0].sourceItem.url&quot;:&quot;{hosturl}/_layouts/15/sharepoint.aspx&quot;,
						&quot;items[1].sourceItem.url&quot;:&quot;{hosturl}/sites/$($prefix)-COL-Hub&quot;},
					
					&quot;componentDependencies&quot;:{&quot;layoutComponentId&quot;:&quot;706e33c8-af37-4e7b-9d22-6e5694d92a6f&quot;}}, 
					&quot;dynamicDataPaths&quot;: {}, &quot;dynamicDataValues&quot;: {}}" ControlId="c70391ea-0b10-4ee9-b2b4-006d3fcad0cd" Order="4" Column="1" />
					
                <pnp:CanvasControl WebPartType="LinkPreview" JsonControlData="{&quot;id&quot;: &quot;6410b3b6-d440-4663-8744-378976dc041e&quot;, 
				
					&quot;instanceId&quot;: &quot;ad97f067-5c9a-48f7-a839-4c63fd16942b&quot;, 
					&quot;title&quot;: &quot;Link&quot;, 
					&quot;description&quot;: &quot;Hinzufügen eines Links und seiner Vorschau für eine Seite, ein Video oder Bild.&quot;, 
					&quot;dataVersion&quot;: &quot;1.0&quot;, 
					&quot;properties&quot;: {&quot;linkPreviewComponentMode&quot;:2,
					&quot;previewContent&quot;:{},
					&quot;title&quot;:&quot;&quot;,
					&quot;description&quot;:&quot;&quot;,
					&quot;url&quot;:&quot;&quot;,
					&quot;imageURL&quot;:&quot;&quot;}, 
					&quot;serverProcessedContent&quot;: {&quot;htmlStrings&quot;:{},
					&quot;searchablePlainTexts&quot;:{},
					&quot;imageSources&quot;:{},
					&quot;links&quot;:{}}, 
					&quot;dynamicDataPaths&quot;: {}, 
					&quot;dynamicDataValues&quot;: {}}" ControlId="6410b3b6-d440-4663-8744-378976dc041e" Order="5" Column="1" />
					
              </pnp:Controls>
            </pnp:Section>
          </pnp:Sections>
        </pnp:ClientSidePage>
      </pnp:ClientSidePages>
    </pnp:ProvisioningTemplate>
  </pnp:Templates>
</pnp:Provisioning>
"@
$homePageTemplateDocumentSiteCOL = @"
<?xml version="1.0"?>
<pnp:Provisioning xmlns:pnp="http://schemas.dev.office.com/PnP/2022/09/ProvisioningSchema">
  <pnp:Preferences Generator="PnP.Framework, Version=1.11.2.0, Culture=neutral, PublicKeyToken=0d501f89f11b748c" />
  <pnp:Templates ID="CONTAINER-TEMPLATE-C1EDC7B9CFE0459096B49AB11D7BA245">
    <pnp:ProvisioningTemplate ID="TEMPLATE-C1EDC7B9CFE0459096B49AB11D7BA245" Version="0" Scope="Undefined">
      <pnp:ClientSidePages>
        <pnp:ClientSidePage PromoteAsNewsArticle="false" PromoteAsTemplate="false" Overwrite="true" Layout="Home" EnableComments="false" Title="Homepage" ThumbnailUrl="" PageName="Home.aspx">
          <pnp:Header Type="Default" LayoutType="FullWidthImage" ShowTopicHeader="false" ShowPublishDate="false" ShowBackgroundGradient="false" TopicHeader="" AlternativeText="" Authors="" AuthorByLineId="-1" />
          <pnp:Sections>
            <pnp:Section Order="1" Type="OneColumn">
              <pnp:Controls>
                <pnp:CanvasControl WebPartType="List" JsonControlData="{&quot;id&quot;: &quot;f92bf067-bc19-489e-a556-7fe95f508720&quot;, &quot;instanceId&quot;: &quot;529cd7e5-72ee-4552-8242-bfd0f2e67f6c&quot;, &quot;title&quot;: &quot;Dokumentbibliothek&quot;, &quot;description&quot;: &quot;&quot;, &quot;dataVersion&quot;: &quot;1.0&quot;, &quot;properties&quot;: {&quot;isDocumentLibrary&quot;:true,&quot;showDefaultDocumentLibrary&quot;:true,&quot;webpartHeightKey&quot;:4,&quot;selectedListUrl&quot;:&quot;&quot;}, &quot;serverProcessedContent&quot;: {&quot;htmlStrings&quot;:{},&quot;searchablePlainTexts&quot;:{&quot;listTitle&quot;:&quot;Dokumente&quot;},&quot;imageSources&quot;:{},&quot;links&quot;:{}}, &quot;dynamicDataPaths&quot;: {}, &quot;dynamicDataValues&quot;: {&quot;filterBy&quot;:{}}}" ControlId="f92bf067-bc19-489e-a556-7fe95f508720" Order="1" Column="1" />
              </pnp:Controls>
            </pnp:Section>
            <pnp:Section Order="2" Type="TwoColumnLeft">
              <pnp:Controls>
                <pnp:CanvasControl WebPartType="News" JsonControlData="{&quot;id&quot;: &quot;8c88f208-6c77-4bdb-86a0-0c47b4316588&quot;, &quot;instanceId&quot;: &quot;3c6fde1d-e9a5-417f-a4bf-e37a58c313f8&quot;, &quot;title&quot;: &quot;Neuigkeiten&quot;, &quot;description&quot;: &quot;&quot;, &quot;dataVersion&quot;: &quot;1.12&quot;, &quot;properties&quot;: {&quot;layoutId&quot;:&quot;FeaturedNews&quot;,&quot;dataProviderId&quot;:&quot;news&quot;,&quot;emptyStateHelpItemsCount&quot;:&quot;1&quot;,&quot;showChrome&quot;:true,&quot;carouselSettings&quot;:{&quot;autoplay&quot;:false,&quot;autoplaySpeed&quot;:5,&quot;dots&quot;:true,&quot;lazyLoad&quot;:true},&quot;showNewsMetadata&quot;:{&quot;showSocialActions&quot;:false,&quot;showAuthor&quot;:true,&quot;showDate&quot;:true},&quot;newsDataSourceProp&quot;:1,&quot;carouselHeroWrapperComponentId&quot;:&quot;&quot;,&quot;prefetchCount&quot;:4,&quot;filters&quot;:[{&quot;filterType&quot;:1,&quot;value&quot;:&quot;&quot;,&quot;values&quot;:[]}],&quot;newsSiteList&quot;:[],&quot;renderItemsSliderValue&quot;:4,&quot;layoutComponentId&quot;:&quot;&quot;,&quot;webId&quot;:&quot;{siteid}&quot;,&quot;siteId&quot;:&quot;{sitecollectionid}&quot;,&quot;filterKQLQuery&quot;:&quot;&quot;}, &quot;serverProcessedContent&quot;: {&quot;htmlStrings&quot;:{},&quot;searchablePlainTexts&quot;:{},&quot;imageSources&quot;:{},&quot;links&quot;:{&quot;baseUrl&quot;:&quot;{site}&quot;}}, &quot;dynamicDataPaths&quot;: {}, &quot;dynamicDataValues&quot;: {}}" ControlId="8c88f208-6c77-4bdb-86a0-0c47b4316588" Order="1" Column="1" />
                <pnp:CanvasControl WebPartType="SiteActivity" JsonControlData="{&quot;id&quot;: &quot;eb95c819-ab8f-4689-bd03-0c2d65d47b1f&quot;, &quot;instanceId&quot;: &quot;47d192c0-9ceb-4907-b3e0-4727212f7e6c&quot;, &quot;title&quot;: &quot;Websiteaktivität&quot;, &quot;description&quot;: &quot;&quot;, &quot;dataVersion&quot;: &quot;1.0&quot;, &quot;properties&quot;: {&quot;maxItems&quot;:9}, &quot;serverProcessedContent&quot;: {&quot;htmlStrings&quot;:{},&quot;searchablePlainTexts&quot;:{},&quot;imageSources&quot;:{},&quot;links&quot;:{}}, &quot;dynamicDataPaths&quot;: {}, &quot;dynamicDataValues&quot;: {}}" ControlId="eb95c819-ab8f-4689-bd03-0c2d65d47b1f" Order="2" Column="1" />
                <pnp:CanvasControl WebPartType="QuickLinks" JsonControlData="{&quot;id&quot;: &quot;c70391ea-0b10-4ee9-b2b4-006d3fcad0cd&quot;, &quot;instanceId&quot;: &quot;3ce69596-0170-4e31-aeb5-77aa76aea7c1&quot;, &quot;title&quot;: &quot;Quicklinks&quot;, &quot;description&quot;: &quot;&quot;, &quot;dataVersion&quot;: &quot;2.2&quot;, &quot;properties&quot;: {&quot;items&quot;:[{&quot;sourceItem&quot;:{&quot;itemType&quot;:2,&quot;fileExtension&quot;:&quot;&quot;,&quot;progId&quot;:&quot;&quot;},&quot;thumbnailType&quot;:2,&quot;id&quot;:1,&quot;description&quot;:&quot;&quot;,&quot;altText&quot;:&quot;&quot;,&quot;rawPreviewImageMinCanvasWidth&quot;:32767,&quot;fabricReactIcon&quot;:{&quot;iconName&quot;:&quot;sharepointappicon16&quot;}},{&quot;sourceItem&quot;:{&quot;itemType&quot;:2,&quot;fileExtension&quot;:&quot;&quot;,&quot;progId&quot;:&quot;&quot;},&quot;thumbnailType&quot;:2,&quot;id&quot;:2,&quot;description&quot;:&quot;&quot;,&quot;altText&quot;:&quot;&quot;,&quot;rawPreviewImageMinCanvasWidth&quot;:32767}],&quot;isMigrated&quot;:true,&quot;layoutId&quot;:&quot;List&quot;,&quot;shouldShowThumbnail&quot;:true,&quot;hideWebPartWhenEmpty&quot;:true,&quot;dataProviderId&quot;:&quot;QuickLinks&quot;,&quot;listLayoutOptions&quot;:{&quot;showDescription&quot;:false,&quot;showIcon&quot;:true},&quot;imageWidth&quot;:100,&quot;buttonLayoutOptions&quot;:{&quot;showDescription&quot;:false,&quot;buttonTreatment&quot;:2,&quot;iconPositionType&quot;:2,&quot;textAlignmentVertical&quot;:2,&quot;textAlignmentHorizontal&quot;:2,&quot;linesOfText&quot;:2},&quot;waffleLayoutOptions&quot;:{&quot;iconSize&quot;:1,&quot;onlyShowThumbnail&quot;:false},&quot;webId&quot;:&quot;{siteid}&quot;,&quot;siteId&quot;:&quot;{sitecollectionid}&quot;,&quot;pane_link_button&quot;:0,&quot;iconPicker&quot;:&quot;sharepointappicon16&quot;}, &quot;serverProcessedContent&quot;: {&quot;htmlStrings&quot;:{},&quot;searchablePlainTexts&quot;:{&quot;title&quot;:&quot;Quicklinks&quot;,&quot;items[0].title&quot;:&quot;Collaboration Hub&quot;,&quot;items[1].title&quot;:&quot;$($AlyaCompanyName) Webseite&quot;},&quot;imageSources&quot;:{},&quot;links&quot;:{&quot;baseUrl&quot;:&quot;https://{fqdn}{site}&quot;,&quot;items[0].sourceItem.url&quot;:&quot;/sites/$($AlyaCompanyNameShortM365)SP-COL-Hub&quot;,&quot;items[1].sourceItem.url&quot;:&quot;$($AlyaWebPage)&quot;},&quot;componentDependencies&quot;:{&quot;layoutComponentId&quot;:&quot;706e33c8-af37-4e7b-9d22-6e5694d92a6f&quot;}}, &quot;dynamicDataPaths&quot;: {}, &quot;dynamicDataValues&quot;: {}}" ControlId="c70391ea-0b10-4ee9-b2b4-006d3fcad0cd" Order="1" Column="2" />
              </pnp:Controls>
            </pnp:Section>
          </pnp:Sections>
        </pnp:ClientSidePage>
      </pnp:ClientSidePages>
    </pnp:ProvisioningTemplate>
  </pnp:Templates>
</pnp:Provisioning>
"@
$homePageTemplateDocumentSiteADM = @"
<?xml version="1.0"?>
<pnp:Provisioning xmlns:pnp="http://schemas.dev.office.com/PnP/2022/09/ProvisioningSchema">
  <pnp:Preferences Generator="PnP.Framework, Version=1.11.2.0, Culture=neutral, PublicKeyToken=0d501f89f11b748c" />
  <pnp:Templates ID="CONTAINER-TEMPLATE-C1EDC7B9CFE0459096B49AB11D7BA245">
    <pnp:ProvisioningTemplate ID="TEMPLATE-C1EDC7B9CFE0459096B49AB11D7BA245" Version="0" Scope="Undefined">
      <pnp:ClientSidePages>
        <pnp:ClientSidePage PromoteAsNewsArticle="false" PromoteAsTemplate="false" Overwrite="true" Layout="Home" EnableComments="false" Title="Homepage" ThumbnailUrl="" PageName="Home.aspx">
          <pnp:Header Type="Default" LayoutType="FullWidthImage" ShowTopicHeader="false" ShowPublishDate="false" ShowBackgroundGradient="false" TopicHeader="" AlternativeText="" Authors="" AuthorByLineId="-1" />
          <pnp:Sections>
            <pnp:Section Order="1" Type="OneColumn">
              <pnp:Controls>
                <pnp:CanvasControl WebPartType="List" JsonControlData="{&quot;id&quot;: &quot;f92bf067-bc19-489e-a556-7fe95f508720&quot;, &quot;instanceId&quot;: &quot;529cd7e5-72ee-4552-8242-bfd0f2e67f6c&quot;, &quot;title&quot;: &quot;Dokumentbibliothek&quot;, &quot;description&quot;: &quot;&quot;, &quot;dataVersion&quot;: &quot;1.0&quot;, &quot;properties&quot;: {&quot;isDocumentLibrary&quot;:true,&quot;showDefaultDocumentLibrary&quot;:true,&quot;webpartHeightKey&quot;:4,&quot;selectedListUrl&quot;:&quot;&quot;}, &quot;serverProcessedContent&quot;: {&quot;htmlStrings&quot;:{},&quot;searchablePlainTexts&quot;:{&quot;listTitle&quot;:&quot;Dokumente&quot;},&quot;imageSources&quot;:{},&quot;links&quot;:{}}, &quot;dynamicDataPaths&quot;: {}, &quot;dynamicDataValues&quot;: {&quot;filterBy&quot;:{}}}" ControlId="f92bf067-bc19-489e-a556-7fe95f508720" Order="1" Column="1" />
              </pnp:Controls>
            </pnp:Section>
            <pnp:Section Order="2" Type="TwoColumnLeft">
              <pnp:Controls>
                <pnp:CanvasControl WebPartType="News" JsonControlData="{&quot;id&quot;: &quot;8c88f208-6c77-4bdb-86a0-0c47b4316588&quot;, &quot;instanceId&quot;: &quot;3c6fde1d-e9a5-417f-a4bf-e37a58c313f8&quot;, &quot;title&quot;: &quot;Neuigkeiten&quot;, &quot;description&quot;: &quot;&quot;, &quot;dataVersion&quot;: &quot;1.12&quot;, &quot;properties&quot;: {&quot;layoutId&quot;:&quot;FeaturedNews&quot;,&quot;dataProviderId&quot;:&quot;news&quot;,&quot;emptyStateHelpItemsCount&quot;:&quot;1&quot;,&quot;showChrome&quot;:true,&quot;carouselSettings&quot;:{&quot;autoplay&quot;:false,&quot;autoplaySpeed&quot;:5,&quot;dots&quot;:true,&quot;lazyLoad&quot;:true},&quot;showNewsMetadata&quot;:{&quot;showSocialActions&quot;:false,&quot;showAuthor&quot;:true,&quot;showDate&quot;:true},&quot;newsDataSourceProp&quot;:1,&quot;carouselHeroWrapperComponentId&quot;:&quot;&quot;,&quot;prefetchCount&quot;:4,&quot;filters&quot;:[{&quot;filterType&quot;:1,&quot;value&quot;:&quot;&quot;,&quot;values&quot;:[]}],&quot;newsSiteList&quot;:[],&quot;renderItemsSliderValue&quot;:4,&quot;layoutComponentId&quot;:&quot;&quot;,&quot;webId&quot;:&quot;{siteid}&quot;,&quot;siteId&quot;:&quot;{sitecollectionid}&quot;,&quot;filterKQLQuery&quot;:&quot;&quot;}, &quot;serverProcessedContent&quot;: {&quot;htmlStrings&quot;:{},&quot;searchablePlainTexts&quot;:{},&quot;imageSources&quot;:{},&quot;links&quot;:{&quot;baseUrl&quot;:&quot;{site}&quot;}}, &quot;dynamicDataPaths&quot;: {}, &quot;dynamicDataValues&quot;: {}}" ControlId="8c88f208-6c77-4bdb-86a0-0c47b4316588" Order="1" Column="1" />
                <pnp:CanvasControl WebPartType="SiteActivity" JsonControlData="{&quot;id&quot;: &quot;eb95c819-ab8f-4689-bd03-0c2d65d47b1f&quot;, &quot;instanceId&quot;: &quot;47d192c0-9ceb-4907-b3e0-4727212f7e6c&quot;, &quot;title&quot;: &quot;Websiteaktivität&quot;, &quot;description&quot;: &quot;&quot;, &quot;dataVersion&quot;: &quot;1.0&quot;, &quot;properties&quot;: {&quot;maxItems&quot;:9}, &quot;serverProcessedContent&quot;: {&quot;htmlStrings&quot;:{},&quot;searchablePlainTexts&quot;:{},&quot;imageSources&quot;:{},&quot;links&quot;:{}}, &quot;dynamicDataPaths&quot;: {}, &quot;dynamicDataValues&quot;: {}}" ControlId="eb95c819-ab8f-4689-bd03-0c2d65d47b1f" Order="2" Column="1" />
                <pnp:CanvasControl WebPartType="QuickLinks" JsonControlData="{&quot;id&quot;: &quot;c70391ea-0b10-4ee9-b2b4-006d3fcad0cd&quot;, &quot;instanceId&quot;: &quot;3ce69596-0170-4e31-aeb5-77aa76aea7c1&quot;, &quot;title&quot;: &quot;Quicklinks&quot;, &quot;description&quot;: &quot;&quot;, &quot;dataVersion&quot;: &quot;2.2&quot;, &quot;properties&quot;: {&quot;items&quot;:[{&quot;sourceItem&quot;:{&quot;itemType&quot;:2,&quot;fileExtension&quot;:&quot;&quot;,&quot;progId&quot;:&quot;&quot;},&quot;thumbnailType&quot;:2,&quot;id&quot;:1,&quot;description&quot;:&quot;&quot;,&quot;altText&quot;:&quot;&quot;,&quot;rawPreviewImageMinCanvasWidth&quot;:32767,&quot;fabricReactIcon&quot;:{&quot;iconName&quot;:&quot;sharepointappicon16&quot;}},{&quot;sourceItem&quot;:{&quot;itemType&quot;:2,&quot;fileExtension&quot;:&quot;&quot;,&quot;progId&quot;:&quot;&quot;},&quot;thumbnailType&quot;:2,&quot;id&quot;:2,&quot;description&quot;:&quot;&quot;,&quot;altText&quot;:&quot;&quot;,&quot;rawPreviewImageMinCanvasWidth&quot;:32767}],&quot;isMigrated&quot;:true,&quot;layoutId&quot;:&quot;List&quot;,&quot;shouldShowThumbnail&quot;:true,&quot;hideWebPartWhenEmpty&quot;:true,&quot;dataProviderId&quot;:&quot;QuickLinks&quot;,&quot;listLayoutOptions&quot;:{&quot;showDescription&quot;:false,&quot;showIcon&quot;:true},&quot;imageWidth&quot;:100,&quot;buttonLayoutOptions&quot;:{&quot;showDescription&quot;:false,&quot;buttonTreatment&quot;:2,&quot;iconPositionType&quot;:2,&quot;textAlignmentVertical&quot;:2,&quot;textAlignmentHorizontal&quot;:2,&quot;linesOfText&quot;:2},&quot;waffleLayoutOptions&quot;:{&quot;iconSize&quot;:1,&quot;onlyShowThumbnail&quot;:false},&quot;webId&quot;:&quot;{siteid}&quot;,&quot;siteId&quot;:&quot;{sitecollectionid}&quot;,&quot;pane_link_button&quot;:0,&quot;iconPicker&quot;:&quot;sharepointappicon16&quot;}, &quot;serverProcessedContent&quot;: {&quot;htmlStrings&quot;:{},&quot;searchablePlainTexts&quot;:{&quot;title&quot;:&quot;Quicklinks&quot;,&quot;items[0].title&quot;:&quot;Administration Hub&quot;,&quot;items[1].title&quot;:&quot;SharePoint Home&quot;},&quot;imageSources&quot;:{},&quot;links&quot;:{&quot;baseUrl&quot;:&quot;https://{fqdn}{site}&quot;,&quot;items[0].sourceItem.url&quot;:&quot;/sites/$($AlyaCompanyNameShortM365)SP-ADM-Hub&quot;,&quot;items[1].sourceItem.url&quot;:&quot;/_layouts/15/sharepoint.aspx&quot;},&quot;componentDependencies&quot;:{&quot;layoutComponentId&quot;:&quot;706e33c8-af37-4e7b-9d22-6e5694d92a6f&quot;}}, &quot;dynamicDataPaths&quot;: {}, &quot;dynamicDataValues&quot;: {}}" ControlId="c70391ea-0b10-4ee9-b2b4-006d3fcad0cd" Order="1" Column="2" />
              </pnp:Controls>
            </pnp:Section>
          </pnp:Sections>
        </pnp:ClientSidePage>
      </pnp:ClientSidePages>
    </pnp:ProvisioningTemplate>
  </pnp:Templates>
</pnp:Provisioning>
"@
$hubSites = @(
    <#@{
        short = "PRS"
        title = "$prefix-PRS-Hub"
        url = "$prefix-PRS-Hub"
        parent = $null
        externalSharing = $false
        template = "CommunicationSite" # TeamSite, CommunicationSite
        locale4Creation = 1031 #TODO from config
        description = "Hub Seite für persönliche Seiten"
        siteScriptDescription = "Fügt der Hub Site das PRS Design hinzu"
        siteScript = $defaultSiteScript
        subSiteScript = $defaultSubSiteScript
        headerLayout = "Compact"   # Standard, Compact (others not yet supported by MS)
        headerEmphasis = "None"  # None, Neutral, Soft, Strong
        siteLogoUrl = $AlyaLogoUrlQuad
        homePageTemplate = $homePageTemplateGenHubTeamSite
    },#>
    @{
        short = "ADM"
        title = "$prefix-ADM-Hub"
        url = "$prefix-ADM-Hub"
        parent = $null
        externalSharing = $false
        template = "CommunicationSite" # TeamSite, CommunicationSite
        locale4Creation = 1031 #TODO from config
        description = "Hub Seite für die Zusammenarbeit in der Administration"
        siteScriptDescription = "Fügt der Hub Site das ADM Design hinzu"
        siteScript = $defaultSiteScript
        subSiteScript = $defaultSubSiteScript
        headerLayout = "Compact"   # Standard, Compact (others not yet supported by MS)
        headerEmphasis = "None"  # None, Neutral, Soft, Strong
        siteLogoUrl = $AlyaLogoUrlQuad
        homePageTemplate = $homePageTemplateGenHubTeamSite
    },
    <#@{
        short = "CUS"
        title = "$prefix-CUS-Hub"
        url = "$prefix-CUS-Hub"
        parent = $null
        externalSharing = $false
        template = "CommunicationSite" # TeamSite, CommunicationSite
        locale4Creation = 1031 #TODO from config
        description = "Hub Seite für die Zusammenarbeit mit Kunden"
        siteScriptDescription = "Fügt der Hub Site das CUS Design hinzu"
        siteScript = $defaultSiteScript
        subSiteScript = $cusSubSiteScript
        headerLayout = "Compact"   # Standard, Compact (others not yet supported by MS)
        headerEmphasis = "None"  # None, Neutral, Soft, Strong
        siteLogoUrl = $AlyaLogoUrlQuad
        homePageTemplate = $homePageTemplateGenHubTeamSite
    },
    @{
        short = "PRT"
        title = "$prefix-PRT-Hub"
        url = "$prefix-PRT-Hub"
        parent = $null
        externalSharing = $false
        template = "CommunicationSite" # TeamSite, CommunicationSite
        locale4Creation = 1031 #TODO from config
        description = "Hub Seite für die Zusammenarbeit mit Partnern"
        siteScriptDescription = "Fügt der Hub Site das PRT Design hinzu"
        siteScript = $defaultSiteScript
        subSiteScript = $prtSubSiteScript
        headerLayout = "Compact"   # Standard, Compact (others not yet supported by MS)
        headerEmphasis = "None"  # None, Neutral, Soft, Strong
        siteLogoUrl = $AlyaLogoUrlQuad
        homePageTemplate = $homePageTemplateGenHubTeamSite
    },#>
    @{
        short = "COL"
        title = "$prefix-COL-Hub"
        url = "$prefix-COL-Hub"
        parent = $null
        externalSharing = $true
        template = "CommunicationSite" # TeamSite, CommunicationSite
        locale4Creation = 1031 #TODO from config
        description = "Hub Seite für die Kollaboration mit Externen"
        siteScriptDescription = "Fügt der Hub Site das COL Design hinzu"
        siteScript = $defaultSiteScript
        subSiteScript = $defaultSubSiteScript
        headerLayout = "Compact"   # Standard, Compact (others not yet supported by MS)
        headerEmphasis = "None"  # None, Neutral, Soft, Strong
        siteLogoUrl = $AlyaLogoUrlQuad
        homePageTemplate = $homePageTemplateColHubTeamSite
    }
)
$rootSiteHeaderLayout = "Compact"   # Standard, Compact (others not yet supported by MS)
$rootSiteHeaderEmphasis = "None"  # None, Neutral, Soft, Strong
$rootSiteSiteLogoUrl = $AlyaLogoUrlQuad
$rootSiteQuickLaunchEnabled = $false

# SIG # Begin signature block
# MII2OwYJKoZIhvcNAQcCoII2LDCCNigCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBPq9t5hfBhfG+i
# ewQ/q2iDCgqijWcJBRAXWE5nfWTqIaCCFIswggWiMIIEiqADAgECAhB4AxhCRXCK
# Qc9vAbjutKlUMA0GCSqGSIb3DQEBDAUAMEwxIDAeBgNVBAsTF0dsb2JhbFNpZ24g
# Um9vdCBDQSAtIFIzMRMwEQYDVQQKEwpHbG9iYWxTaWduMRMwEQYDVQQDEwpHbG9i
# YWxTaWduMB4XDTIwMDcyODAwMDAwMFoXDTI5MDMxODAwMDAwMFowUzELMAkGA1UE
# BhMCQkUxGTAXBgNVBAoTEEdsb2JhbFNpZ24gbnYtc2ExKTAnBgNVBAMTIEdsb2Jh
# bFNpZ24gQ29kZSBTaWduaW5nIFJvb3QgUjQ1MIICIjANBgkqhkiG9w0BAQEFAAOC
# Ag8AMIICCgKCAgEAti3FMN166KuQPQNysDpLmRZhsuX/pWcdNxzlfuyTg6qE9aND
# m5hFirhjV12bAIgEJen4aJJLgthLyUoD86h/ao+KYSe9oUTQ/fU/IsKjT5GNswWy
# KIKRXftZiAULlwbCmPgspzMk7lA6QczwoLB7HU3SqFg4lunf+RuRu4sQLNLHQx2i
# CXShgK975jMKDFlrjrz0q1qXe3+uVfuE8ID+hEzX4rq9xHWhb71hEHREspgH4nSr
# /2jcbCY+6R/l4ASHrTDTDI0DfFW4FnBcJHggJetnZ4iruk40mGtwEd44ytS+ocCc
# 4d8eAgHYO+FnQ4S2z/x0ty+Eo7+6CTc9Z2yxRVwZYatBg/WsHet3DUZHc86/vZWV
# 7Z0riBD++ljop1fhs8+oWukHJZsSxJ6Acj2T3IyU3ztE5iaA/NLDA/CMDNJF1i7n
# j5ie5gTuQm5nfkIWcWLnBPlgxmShtpyBIU4rxm1olIbGmXRzZzF6kfLUjHlufKa7
# fkZvTcWFEivPmiJECKiFN84HYVcGFxIkwMQxc6GYNVdHfhA6RdktpFGQmKmgBzfE
# ZRqqHGsWd/enl+w/GTCZbzH76kCy59LE+snQ8FB2dFn6jW0XMr746X4D9OeHdZrU
# SpEshQMTAitCgPKJajbPyEygzp74y42tFqfT3tWbGKfGkjrxgmPxLg4kZN8CAwEA
# AaOCAXcwggFzMA4GA1UdDwEB/wQEAwIBhjATBgNVHSUEDDAKBggrBgEFBQcDAzAP
# BgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBQfAL9GgAr8eDm3pbRD2VZQu86WOzAf
# BgNVHSMEGDAWgBSP8Et/qC5FJK5NUPpjmove4t0bvDB6BggrBgEFBQcBAQRuMGww
# LQYIKwYBBQUHMAGGIWh0dHA6Ly9vY3NwLmdsb2JhbHNpZ24uY29tL3Jvb3RyMzA7
# BggrBgEFBQcwAoYvaHR0cDovL3NlY3VyZS5nbG9iYWxzaWduLmNvbS9jYWNlcnQv
# cm9vdC1yMy5jcnQwNgYDVR0fBC8wLTAroCmgJ4YlaHR0cDovL2NybC5nbG9iYWxz
# aWduLmNvbS9yb290LXIzLmNybDBHBgNVHSAEQDA+MDwGBFUdIAAwNDAyBggrBgEF
# BQcCARYmaHR0cHM6Ly93d3cuZ2xvYmFsc2lnbi5jb20vcmVwb3NpdG9yeS8wDQYJ
# KoZIhvcNAQEMBQADggEBAKz3zBWLMHmoHQsoiBkJ1xx//oa9e1ozbg1nDnti2eEY
# XLC9E10dI645UHY3qkT9XwEjWYZWTMytvGQTFDCkIKjgP+icctx+89gMI7qoLao8
# 9uyfhzEHZfU5p1GCdeHyL5f20eFlloNk/qEdUfu1JJv10ndpvIUsXPpYd9Gup7EL
# 4tZ3u6m0NEqpbz308w2VXeb5ekWwJRcxLtv3D2jmgx+p9+XUnZiM02FLL8Mofnre
# kw60faAKbZLEtGY/fadY7qz37MMIAas4/AocqcWXsojICQIZ9lyaGvFNbDDUswar
# AGBIDXirzxetkpNiIHd1bL3IMrTcTevZ38GQlim9wX8wggboMIIE0KADAgECAhB3
# vQ4Ft1kLth1HYVMeP3XtMA0GCSqGSIb3DQEBCwUAMFMxCzAJBgNVBAYTAkJFMRkw
# FwYDVQQKExBHbG9iYWxTaWduIG52LXNhMSkwJwYDVQQDEyBHbG9iYWxTaWduIENv
# ZGUgU2lnbmluZyBSb290IFI0NTAeFw0yMDA3MjgwMDAwMDBaFw0zMDA3MjgwMDAw
# MDBaMFwxCzAJBgNVBAYTAkJFMRkwFwYDVQQKExBHbG9iYWxTaWduIG52LXNhMTIw
# MAYDVQQDEylHbG9iYWxTaWduIEdDQyBSNDUgRVYgQ29kZVNpZ25pbmcgQ0EgMjAy
# MDCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAMsg75ceuQEyQ6BbqYoj
# /SBerjgSi8os1P9B2BpV1BlTt/2jF+d6OVzA984Ro/ml7QH6tbqT76+T3PjisxlM
# g7BKRFAEeIQQaqTWlpCOgfh8qy+1o1cz0lh7lA5tD6WRJiqzg09ysYp7ZJLQ8LRV
# X5YLEeWatSyyEc8lG31RK5gfSaNf+BOeNbgDAtqkEy+FSu/EL3AOwdTMMxLsvUCV
# 0xHK5s2zBZzIU+tS13hMUQGSgt4T8weOdLqEgJ/SpBUO6K/r94n233Hw0b6nskEz
# IHXMsdXtHQcZxOsmd/KrbReTSam35sOQnMa47MzJe5pexcUkk2NvfhCLYc+YVaMk
# oog28vmfvpMusgafJsAMAVYS4bKKnw4e3JiLLs/a4ok0ph8moKiueG3soYgVPMLq
# 7rfYrWGlr3A2onmO3A1zwPHkLKuU7FgGOTZI1jta6CLOdA6vLPEV2tG0leis1Ult
# 5a/dm2tjIF2OfjuyQ9hiOpTlzbSYszcZJBJyc6sEsAnchebUIgTvQCodLm3HadNu
# twFsDeCXpxbmJouI9wNEhl9iZ0y1pzeoVdwDNoxuz202JvEOj7A9ccDhMqeC5LYy
# AjIwfLWTyCH9PIjmaWP47nXJi8Kr77o6/elev7YR8b7wPcoyPm593g9+m5XEEofn
# GrhO7izB36Fl6CSDySrC/blTAgMBAAGjggGtMIIBqTAOBgNVHQ8BAf8EBAMCAYYw
# EwYDVR0lBAwwCgYIKwYBBQUHAwMwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4E
# FgQUJZ3Q/FkJhmPF7POxEztXHAOSNhEwHwYDVR0jBBgwFoAUHwC/RoAK/Hg5t6W0
# Q9lWULvOljswgZMGCCsGAQUFBwEBBIGGMIGDMDkGCCsGAQUFBzABhi1odHRwOi8v
# b2NzcC5nbG9iYWxzaWduLmNvbS9jb2Rlc2lnbmluZ3Jvb3RyNDUwRgYIKwYBBQUH
# MAKGOmh0dHA6Ly9zZWN1cmUuZ2xvYmFsc2lnbi5jb20vY2FjZXJ0L2NvZGVzaWdu
# aW5ncm9vdHI0NS5jcnQwQQYDVR0fBDowODA2oDSgMoYwaHR0cDovL2NybC5nbG9i
# YWxzaWduLmNvbS9jb2Rlc2lnbmluZ3Jvb3RyNDUuY3JsMFUGA1UdIAROMEwwQQYJ
# KwYBBAGgMgECMDQwMgYIKwYBBQUHAgEWJmh0dHBzOi8vd3d3Lmdsb2JhbHNpZ24u
# Y29tL3JlcG9zaXRvcnkvMAcGBWeBDAEDMA0GCSqGSIb3DQEBCwUAA4ICAQAldaAJ
# yTm6t6E5iS8Yn6vW6x1L6JR8DQdomxyd73G2F2prAk+zP4ZFh8xlm0zjWAYCImbV
# YQLFY4/UovG2XiULd5bpzXFAM4gp7O7zom28TbU+BkvJczPKCBQtPUzosLp1pnQt
# pFg6bBNJ+KUVChSWhbFqaDQlQq+WVvQQ+iR98StywRbha+vmqZjHPlr00Bid/XSX
# hndGKj0jfShziq7vKxuav2xTpxSePIdxwF6OyPvTKpIz6ldNXgdeysEYrIEtGiH6
# bs+XYXvfcXo6ymP31TBENzL+u0OF3Lr8psozGSt3bdvLBfB+X3Uuora/Nao2Y8nO
# ZNm9/Lws80lWAMgSK8YnuzevV+/Ezx4pxPTiLc4qYc9X7fUKQOL1GNYe6ZAvytOH
# X5OKSBoRHeU3hZ8uZmKaXoFOlaxVV0PcU4slfjxhD4oLuvU/pteO9wRWXiG7n9dq
# cYC/lt5yA9jYIivzJxZPOOhRQAyuku++PX33gMZMNleElaeEFUgwDlInCI2Oor0i
# xxnJpsoOqHo222q6YV8RJJWk4o5o7hmpSZle0LQ0vdb5QMcQlzFSOTUpEYck08T7
# qWPLd0jV+mL8JOAEek7Q5G7ezp44UCb0IXFl1wkl1MkHAHq4x/N36MXU4lXQ0x72
# f1LiSY25EXIMiEQmM2YBRN/kMw4h3mKJSAfa9TCCB/UwggXdoAMCAQICDCjuDGju
# xOV7dX3H9DANBgkqhkiG9w0BAQsFADBcMQswCQYDVQQGEwJCRTEZMBcGA1UEChMQ
# R2xvYmFsU2lnbiBudi1zYTEyMDAGA1UEAxMpR2xvYmFsU2lnbiBHQ0MgUjQ1IEVW
# IENvZGVTaWduaW5nIENBIDIwMjAwHhcNMjUwMjEzMTYxODAwWhcNMjgwMjA1MDgy
# NzE5WjCCATYxHTAbBgNVBA8MFFByaXZhdGUgT3JnYW5pemF0aW9uMRgwFgYDVQQF
# Ew9DSEUtMjQ1LjIyNi43NDgxEzARBgsrBgEEAYI3PAIBAxMCQ0gxFzAVBgsrBgEE
# AYI3PAIBAhMGQWFyZ2F1MQswCQYDVQQGEwJDSDEPMA0GA1UECBMGQWFyZ2F1MRYw
# FAYDVQQHEw1PYmVyZW50ZmVsZGVuMRQwEgYDVQQJEwtQZnJ1bmR3ZWcgMzEsMCoG
# A1UEChMjQWx5YSBDb25zdWx0aW5nIEluaC4gS29ucmFkIEJydW5uZXIxLDAqBgNV
# BAMTI0FseWEgQ29uc3VsdGluZyBJbmguIEtvbnJhZCBCcnVubmVyMSUwIwYJKoZI
# hvcNAQkBFhZpbmZvQGFseWFjb25zdWx0aW5nLmNoMIICIjANBgkqhkiG9w0BAQEF
# AAOCAg8AMIICCgKCAgEAqrm7S5R5kmdYT3Q2wIa1m1BQW5EfmzvCg+WYiBY94XQT
# AxEACqVq4+3K/ahp+8c7stNOJDZzQyLLcZvtLpLmkj4ZqwgwtoBrKBk3ofkEMD/f
# 46P2IukytvmyUxdM4730Vs6mRvQP+Y6CfsUrWQDgJkiGTldCSH25D3d2eO6PeSdY
# TA3E3kMHBiFI3zxgCq3ZgbdcIn1bUz7wnzxjuAqI7aJ/dIBKDmaNR0+iIhrCFvhD
# o6nZ2Iwj1vAQsSHlHc6SwEvWfNX+Adad3cSiWfj0Bo0GPUKHRayf2pkbOW922shL
# 1yf/30OVyct8rPkMrIKzQhog2R9qJrKJ2xUWwEwiSblWX4DRpdxOROS5PcQB45AH
# hviDcudo30gx8pjwTeCVKkG2XgdqEZoxdAa4ospWn3va+Dn6OumYkUQZ1EkVhDfd
# sbCXAJvYNCbOyx5tPzeZEFP19N5edi6MON9MC/5tZjpcLzsQUgIbHqFfZiQTposx
# /j+7m9WSaK0cDBfYKFOVQJF576yeWaAjMul4gEkXBn6meYNiV/iL8pVcRe+U5cid
# mgdUVveoBPexERaIMz/dIZIqVdLBCgBXcHHoQsPgBq975k8fOLwTQP9NeLVKtPgf
# tnoAWlVn8dIRGdCcOY4eQm7G4b+lSili6HbU+sir3M8pnQa782KRZsf6UruQpqsC
# AwEAAaOCAdkwggHVMA4GA1UdDwEB/wQEAwIHgDCBnwYIKwYBBQUHAQEEgZIwgY8w
# TAYIKwYBBQUHMAKGQGh0dHA6Ly9zZWN1cmUuZ2xvYmFsc2lnbi5jb20vY2FjZXJ0
# L2dzZ2NjcjQ1ZXZjb2Rlc2lnbmNhMjAyMC5jcnQwPwYIKwYBBQUHMAGGM2h0dHA6
# Ly9vY3NwLmdsb2JhbHNpZ24uY29tL2dzZ2NjcjQ1ZXZjb2Rlc2lnbmNhMjAyMDBV
# BgNVHSAETjBMMEEGCSsGAQQBoDIBAjA0MDIGCCsGAQUFBwIBFiZodHRwczovL3d3
# dy5nbG9iYWxzaWduLmNvbS9yZXBvc2l0b3J5LzAHBgVngQwBAzAJBgNVHRMEAjAA
# MEcGA1UdHwRAMD4wPKA6oDiGNmh0dHA6Ly9jcmwuZ2xvYmFsc2lnbi5jb20vZ3Nn
# Y2NyNDVldmNvZGVzaWduY2EyMDIwLmNybDAhBgNVHREEGjAYgRZpbmZvQGFseWFj
# b25zdWx0aW5nLmNoMBMGA1UdJQQMMAoGCCsGAQUFBwMDMB8GA1UdIwQYMBaAFCWd
# 0PxZCYZjxezzsRM7VxwDkjYRMB0GA1UdDgQWBBT5XqSepeGcYSU4OKwKELHy/3vC
# oTANBgkqhkiG9w0BAQsFAAOCAgEAlSgt2/t+Z6P9OglTt1+sobomrQT0Mb97lGDQ
# ZpE364hOTSYkbcqxlRXZ+aINgt2WEe7GPFu+6YoZimCPV4sOfk5NZ6I3ZU+uoTso
# VYpQr3IozYLLNMWEK2WswPHcxx34Il6F59V/wP1RdB73g+4ZprkzsYNqQpXMv3yo
# DsPU9IHP/w3jQRx6Maqlrjn4OCaE3f6XVxDRHv/iFnipQfXUqY2dV9gkoiYL3/dQ
# X6ibUXqjXk6trvZBQr20M+fhhFPYkxfLqu1WdK5UGbkg1MHeWyVBP56cnN6IobNp
# HbGY6Eg0RevcNGiYFZsE9csZPp855t8PVX1YPewvDq2v20wcyxmPcqStJYLzeirM
# Jk0b9UF2hHmIMQRuG/pjn2U5xYNp0Ue0DmCI66irK7LXvziQjFUSa1wdi8RYIXnA
# mrVkGZj2a6/Th1Z4RYEIn1Pc/F4yV9OJAPYN1Mu1LuRiaHDdE77MdhhNW2dniOmj
# 3+nmvWbZfNAI17VybYom4MNB1Cy2gm2615iuO4G6S6kdg8fTaABRh78i8DIgT6LL
# /yMvbDOHhREfFUfowgkx9clsBF1dlAG357pYgAsbS/hqTS0K2jzv38VbhMVuWgtH
# dwO39ACaudnXvAKG9w50/N0DgI54YH/HKWxVyYIltzixRLXN1l+O5MCoXhofW4Qh
# trofETAxgiEGMIIhAgIBATBsMFwxCzAJBgNVBAYTAkJFMRkwFwYDVQQKExBHbG9i
# YWxTaWduIG52LXNhMTIwMAYDVQQDEylHbG9iYWxTaWduIEdDQyBSNDUgRVYgQ29k
# ZVNpZ25pbmcgQ0EgMjAyMAIMKO4MaO7E5Xt1fcf0MA0GCWCGSAFlAwQCAQUAoHww
# EAYKKwYBBAGCNwIBDDECMAAwGQYJKoZIhvcNAQkDMQwGCisGAQQBgjcCAQQwHAYK
# KwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIGur37ol
# YhtDMG1xgfMv7v9q40sCd+js5D83N9fF0ujfMA0GCSqGSIb3DQEBAQUABIICAIHb
# 33ZBrRGjo3vHFKY+wLXK7cDbMWgqyj8inc3ZooB1KIubn/YsuntanBwA4witXNUb
# R3YYCTHiClbxoo1aPVMrTMgOaG7zLPmrbHJ/mylk1I1znFbMtBXv97mrtW8jd0m7
# WlW69lfKkFG28F8b18kS1Et1xdZ/tMJwf5aB8yw1S9PEdQWDsbVnJoXyF/HZLiXP
# 5gkTEfXCFZYUNh4CVp3R3VzVoOMxlqU4VdM2SLDxSgzSZAPYTQ/IgdC17zu6IFJX
# 9ZCMfFUCJG8YEvolqzi0f8KqM15JLTlEFhCNjlV/9viba7FO16R4pdCtmWKgMGu/
# RxfCuXQUPODQGSwFtT48KkmEYLc7JhTvMoMwb+gJVNQYsv1Kn9M9QcKPFwK5Ehnl
# R2+xAuVhdxfH/hulezBuIm7+FZFaxeT31Ca5YjuSme/kPlUdCq8OhMmN3J3zYIQf
# ei5Rtnq/nq/fSXqupI3H8J4M+ya3u4AQhLa1L1NZoqwe4goKQd9keIBrcHeEInSR
# lImR9lXj393HCX8x67msA1PovNvWCG3Q53SKVM64MUTaDBoTOMKKxz9dMjaDW6vZ
# RggXGTO+grgmUNN/D8F42huL53Kl3q7Lk69FE2pVgbGE39lV0jzopPqwGYVfXY+l
# wF1isbxEDXYfBOxwOdtSrFBGp56Vneewe702zb5ZoYId7TCCHekGCisGAQQBgjcD
# AwExgh3ZMIId1QYJKoZIhvcNAQcCoIIdxjCCHcICAQMxDTALBglghkgBZQMEAgIw
# geQGCyqGSIb3DQEJEAEEoIHUBIHRMIHOAgEBBgsrBgEEAaAyAgMCAjAxMA0GCWCG
# SAFlAwQCAQUABCD7mHacnrNhzoKThNhzRZaQg9n0xDv6DOslwdeVKDYmwQIUB18l
# lPV2TQwGUViblTjoRjpMrwkYDzIwMjYxMjAxMDc0NDUwWjADAgEBoF2kWzBZMQsw
# CQYDVQQGEwJCRTEZMBcGA1UEChMQR2xvYmFsU2lnbiBudi1zYTEvMC0GA1UEAxMm
# R2xvYmFsc2lnbiBSNDUgVFNBIGZvciBDb2RlU2lnbiAyMDI2MTCgghlgMIIGijCC
# BHKgAwIBAgIRAIbdZlhVqkp1Nz9GwRvGNnowDQYJKoZIhvcNAQEMBQAwXjELMAkG
# A1UEBhMCQkUxGTAXBgNVBAoTEEdsb2JhbFNpZ24gbnYtc2ExNDAyBgNVBAMTK0ds
# b2JhbFNpZ24gT2ZmbGluZSBSNDUgVGltZXN0YW1waW5nIENBIDIwMjUwHhcNMjYx
# MDIyMDkyNzI4WhcNMzgwMTE3MDAwMDAwWjBZMQswCQYDVQQGEwJCRTEZMBcGA1UE
# ChMQR2xvYmFsU2lnbiBudi1zYTEvMC0GA1UEAxMmR2xvYmFsc2lnbiBSNDUgVFNB
# IGZvciBDb2RlU2lnbiAyMDI2MTAwggGiMA0GCSqGSIb3DQEBAQUAA4IBjwAwggGK
# AoIBgQCfPFHiES65Z5rIUbMftkObBF2NDVWSFgUldV4gCL34MaybU3gX11HfgXmO
# TMSf7uj7nV/tmD5XONg8M/GU5/ibXX1WowFeXWmP0Kog8tsqle1LEp8Um9I/fcsI
# QnH0L9GHms599/aAx6bufG8z5slQdBogu3dx8gM5SDrMBaNqoETGLGL2GhjnU3hS
# sDTvmQNzVldFipsIBk8PjthqfkhFtYGQcF+9Qa35Fsd3CEzTKFy+XRn7L7GHHCvT
# QErRHOdxw5m4AB2rl2+r9bzxLlKHa88E1b5PSrTIrwflY4aXqhWih+1ZnRP2V83f
# QFH1kbDGjhhEa80VW/1h2HLhcXyWfFlRQk09/B8wC9UZEwCRehJLbaCfAf1y/KqO
# S2Ao6cDfPE5ENxXIm6KNRXTPgG1CV2TBbEhfkmKetduLaPi2tEG/+5+qMcnucNAO
# JYTBQ4A6lcdVXAQbKZD3cYa1H113abUdsGwaKJm8tLhnrXT4GvUwNba3NufQoomI
# fmnb/NcCAwEAAaOCAcYwggHCMA4GA1UdDwEB/wQEAwIHgDAWBgNVHSUBAf8EDDAK
# BggrBgEFBQcDCDAMBgNVHRMBAf8EAjAAMB0GA1UdDgQWBBSMpqzuFGrBci3ySycG
# atwuwl5HxjAfBgNVHSMEGDAWgBR3AjsBMQ8edHfDSMjDB2NViKU7ojCBpQYIKwYB
# BQUHAQEEgZgwgZUwQgYIKwYBBQUHMAGGNmh0dHA6Ly9vY3NwLmdsb2JhbHNpZ24u
# Y29tL2dzb2ZmbGluZXI0NXRpbWVzdGFtcGNhMjAyNTBPBggrBgEFBQcwAoZDaHR0
# cDovL3NlY3VyZS5nbG9iYWxzaWduLmNvbS9jYWNlcnQvZ3NvZmZsaW5lcjQ1dGlt
# ZXN0YW1wY2EyMDI1LmNydDBKBgNVHR8EQzBBMD+gPaA7hjlodHRwOi8vY3JsLmds
# b2JhbHNpZ24uY29tL2dzb2ZmbGluZXI0NXRpbWVzdGFtcGNhMjAyNS5jcmwwVgYD
# VR0gBE8wTTAIBgZngQwBBAIwQQYJKwYBBAGgMgEeMDQwMgYIKwYBBQUHAgEWJmh0
# dHBzOi8vd3d3Lmdsb2JhbHNpZ24uY29tL3JlcG9zaXRvcnkvMA0GCSqGSIb3DQEB
# DAUAA4ICAQBD+3HF2/927RAe7SYycVg1Np6s7Nf6GEYVJE0OC26IiS/BuqD+gdOg
# AhKR+Xx41WefiBSQiMLi35arnuGRq5UAo9uUJtwk7iEd9Nvfxz1sTCKM0HeuEgjH
# 0WI6wjtrGshHNC8lKqz/7q/qZR8HTZoKGXvMaSgHUXSQ+9AZURA/nIfLAhB/a98v
# 1/w2XjCUVjUCC5poz0eUj2qeMKxz9h4XZW0cHu34yODeLKZLrxr6d7mn22coVuKH
# VK4UkrFOKcNoZ+JUApXao7uBIRw0MF7956cyRCcHPn1kjVVQ1FT4qDIc8EV92C/m
# J4pAekOv4co6RLE9AE6y3tjvGTxuG6hEObE752Ll3DLOC02UN4AEOxcXsAjcLmO5
# 4XpXdyd4I3ENhoe37hFWjbrIC/z3OMbDBK0pXR7kzw/YlocChy4vzR/qUwGghRAt
# oOeVdfHTK8hkGOzm1sTM7wb812Sy3Bf4k+HMzBhffvqFw8pe3IZfjcAiCxFZd6OJ
# nCBtopWfveDlX/bN2XWSYuC+GFzAEa0jA3pC1WLYryZ3D1LBJ86uCVLgGXaGPDoJ
# cAWR9RGDk7GFiPagFX50UZFUcfBez3A2kK8rpcjWti7UxDM0HKSVlt57sqhw0HQ1
# kVHneqRzDvz5BnElT+5vmxPdqxhB+sdfew0UBmeOjHa9BSuqyx6qDDCCBqAwggSI
# oAMCAQICEQCD2oY3t58MhAyUe4QKUngfMA0GCSqGSIb3DQEBDAUAMFMxCzAJBgNV
# BAYTAkJFMRkwFwYDVQQKExBHbG9iYWxTaWduIG52LXNhMSkwJwYDVQQDEyBHbG9i
# YWxTaWduIFRpbWVzdGFtcGluZyBSb290IFI0NTAeFw0yNTA3MTYwMzA1MDRaFw00
# MTA3MTYwMDAwMDBaMF4xCzAJBgNVBAYTAkJFMRkwFwYDVQQKExBHbG9iYWxTaWdu
# IG52LXNhMTQwMgYDVQQDEytHbG9iYWxTaWduIE9mZmxpbmUgUjQ1IFRpbWVzdGFt
# cGluZyBDQSAyMDI1MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEApHcW
# +O19i+LdAoZFYzS+5X+WYvnWoFqXAfir1hynhUTdH4RW1Db+yOmrQ275jlsQ6bzo
# Z3nN0CMncZX4E0Qhpp6Qvx27+flpfzeMQacD7VciWUiF3TLiu7wT2bBCSENUn3hf
# GMG4PJvYFvO5o4DA1iNvHhG4oSzctodoJfb4c8EjVahCw/NLizB3ra+NWe2gZBSa
# ZKraMxFt676yqx7RcQnjbF4R0OLGovsZt23vU69A5BdoPxdA9zu9rM+qTBsPDVUJ
# exYwEVU0GY7BJ5mUWWniyAPHW0Wv4Azk5t7I0XUIjA3+2OGkr0dVBXVBDyEeGBVr
# YXEdhfVLwuh6HBGJFdIrEY5KoGlpoT+4BBQe4XCH5sv15Uo+M72VKWjPA5Ex3nfF
# JC4P5FW1SR6olCSaIrtnZzc+zgmpSyiD+GcE2udQRQHbDi74enXgazk0+ktpHZ1Z
# 8oTvSaSIREovXSLbH3KC8uFIkXucl7XPH7ZGIrmF9eF4zuoo5FIUnsvV60kLqFDz
# Pk+UbLmgZDUCPlFFBBehaaNvixEymx9ON2KXev+MfK6OZChqGbrOC2wvvAFHyKlT
# ZbVHdqNiu0u5a2T1C9dSTRny1/hxLwcxL9BWPzQLwhsiyXqUzM7uD0lD9+PYMaxU
# YgoVSxqb4xvPCiVqLNabI+WtjEzYfQ0P+6tBTFsCAwEAAaOCAWIwggFeMA4GA1Ud
# DwEB/wQEAwIBhjATBgNVHSUEDDAKBggrBgEFBQcDCDASBgNVHRMBAf8ECDAGAQH/
# AgEAMB0GA1UdDgQWBBR3AjsBMQ8edHfDSMjDB2NViKU7ojAfBgNVHSMEGDAWgBRG
# shx34XsV8KU5oXDe0cQu6m2y3jCBjgYIKwYBBQUHAQEEgYEwfzA3BggrBgEFBQcw
# AYYraHR0cDovL29jc3AuZ2xvYmFsc2lnbi5jb20vdGltZXN0YW1wcm9vdHI0NTBE
# BggrBgEFBQcwAoY4aHR0cDovL3NlY3VyZS5nbG9iYWxzaWduLmNvbS9jYWNlcnQv
# dGltZXN0YW1wcm9vdHI0NS5jcnQwPwYDVR0fBDgwNjA0oDKgMIYuaHR0cDovL2Ny
# bC5nbG9iYWxzaWduLmNvbS90aW1lc3RhbXByb290cjQ1LmNybDARBgNVHSAECjAI
# MAYGBFUdIAAwDQYJKoZIhvcNAQEMBQADggIBADKj7n7RbuRmMZZYXqlMPRJoR6X1
# n//quXGLVfOpFoR9Ya05L94w0ywBjelyGGf+nAB+CZFQ7gUOd2a2bpfpW8Xw5ArM
# +YjPEf8AtC4E6Yr105U1YNjlTSERoWJKc1hkSN5m4dpsYteFykzFQVwX50hYKH3y
# Z6Vcu6Ha0EA5ofzLpi2jK2jbRDCXbFNLi5mO1xKRdB2AzAF0f5C00b4H3d5sCOB8
# njTvAwaTMGEMeTkLWM4Z9Y+3UOtOpo1QuxXbDpXVkLXraG25iL1VtvjxEAy4534n
# UINB9whORicJJSTLba6fOK2f/1QGWEdewWLHAzE+N5oH0QoNRALpJ5JjIfeInvO+
# sQdBidnPuLKJ95HTj7XyMvJhFZjtbHJGlEWx4UgKcuNKLDLXWALfwQDN2Dey3kTf
# d4yw4nQdk1PctLLK3F4L2nnLv94BMkpY+Rfl53oOEN4yTvtwCYP+VDuZrktc7Nac
# oTVxZnKGkv8a1akckdOwQZC+i8Ay1VyzMAX/Tb4+r3c65B7cpAtq3OoUijXUJgvZ
# xci6TX78smL2TYy2tWn+8G4krnXvy2ELR2XYnKEOS4MVmrSCsjM5nxSrghE10VDX
# QbEfa93lhikfFoIuINKzWDLqvu8ZucmxEufxpHjNnnRVXX/Zv5KQq8pu/MQoOz6D
# C74n5+O5bSwvT5sgMIIGozCCBIugAwIBAgIQeEqqgXNmnJAJVOQhyUfrwDANBgkq
# hkiG9w0BAQwFADBMMSAwHgYDVQQLExdHbG9iYWxTaWduIFJvb3QgQ0EgLSBSNjET
# MBEGA1UEChMKR2xvYmFsU2lnbjETMBEGA1UEAxMKR2xvYmFsU2lnbjAeFw0yMDEy
# MDkwMDAwMDBaFw0zNDEyMTAwMDAwMDBaMFMxCzAJBgNVBAYTAkJFMRkwFwYDVQQK
# ExBHbG9iYWxTaWduIG52LXNhMSkwJwYDVQQDEyBHbG9iYWxTaWduIFRpbWVzdGFt
# cGluZyBSb290IFI0NTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBALp0
# M+wn3BI4IRvF02Eo1lq8T9+LzJGEQyRXvGQhvDscHz1PjK0Ht/PF1wLpERSCmqq0
# lHI7cQ0a72hrhXmOr2bqWJgNusF8edL/zbNvMUXQBXQEAHJqJ364Nz86iO2Xg/Wr
# NU0Pn1k79S/fWcV8pTJ2YJbI7e74BH4ZUXKov0RBerx7HjsAm7y64Ja/kP6Nm8Ny
# iwAS+CA6YDj3wcyFivuHeS6hKyDmy6CFkSO2xCgHVCje7BAxT4ryzRQfHt1VHOoo
# MUz5IWqozfOWZ/oBQZvNDwtof7ve8UPqF+Ww3HAis2k2WXRrxuWJKnzlC4Fdqz+P
# uNF2cvN8oqnil0G/zIxF/mHJ9mwHCwAE6BUjT4IqLfbvw/oRNkih0f16OTo0XaMs
# Dpt3UCA0QN2xAzGtX+lih3OWA2H3lLDZXGxP5xTF4fF7DSOczXCMHWreSi2LKrvb
# QhQFB6r7FNwx0/YfbMu+aGZEcE1tF/lx6wVzjpGSdetoXB72RGEYKWLdF2aI7Ci6
# SW/bPnf+uTEfdRwYoqZHvdjuSIU7/bPiDz8qmMaa+oJvsaWlhh1aOvqkbHQPd1Jh
# an+HKd45m4vus0VgMCSXFRIqhTCTJqyWpi3ocG0LqTKtLJsoCnZC8lVhUZiU3u32
# xRdvPBUQsA6tsN7FFvRl0cwvWlYIz5nE8FWRwix5AgMBAAGjggF4MIIBdDAOBgNV
# HQ8BAf8EBAMCAYYwEwYDVR0lBAwwCgYIKwYBBQUHAwgwDwYDVR0TAQH/BAUwAwEB
# /zAdBgNVHQ4EFgQURrIcd+F7FfClOaFw3tHELuptst4wHwYDVR0jBBgwFoAUrmwF
# o5MT4qLn4tcc1sfwf8hnU6AwewYIKwYBBQUHAQEEbzBtMC4GCCsGAQUFBzABhiJo
# dHRwOi8vb2NzcDIuZ2xvYmFsc2lnbi5jb20vcm9vdHI2MDsGCCsGAQUFBzAChi9o
# dHRwOi8vc2VjdXJlLmdsb2JhbHNpZ24uY29tL2NhY2VydC9yb290LXI2LmNydDA2
# BgNVHR8ELzAtMCugKaAnhiVodHRwOi8vY3JsLmdsb2JhbHNpZ24uY29tL3Jvb3Qt
# cjYuY3JsMEcGA1UdIARAMD4wPAYEVR0gADA0MDIGCCsGAQUFBwIBFiZodHRwczov
# L3d3dy5nbG9iYWxzaWduLmNvbS9yZXBvc2l0b3J5LzANBgkqhkiG9w0BAQwFAAOC
# AgEAi0i6Nlc8csXadfnvMvWGvdwSKOOILk82XyaZ7A8BIRCWkjjGcGtt867UDr0l
# 74Z/4omNlaV+KUQDTaqYqPG33OopYyHc7c2ICssQaWF5KUIMI7zpxe9SHi8zN9VP
# ZnpmqUdUM7HdFvLYZHGjMZTlb/ZNS+KEbNDJJWdPyEvQzksF1j37fUH6irHAIeB+
# CLDZZCv56vLHCvTPLgw0YO5su5LwP/F7UhJod1mB9RwupDqMOQMN7eXMr2ZIeWPV
# Sbj/S9IlT0hOkzuTd7CaSGy2oB2zdJ5fvSIEO3w3DYW1w5q73ZxaA420DZ9MdjTV
# ha1Fe7Wfuy6Ju6zIv5JjSMY/yheqDbwAEV+L6ONDhIpDNM39O8Cie9sfuGfIjBXe
# P6Z/xyjvoW9vskHPAiLrAfhLyNJ2byXfXtpoaD17RATCQW5JO6eYVgTt0SYrBJTb
# 5O1mjj2AnaSkVXlQXuP4Gh/AFm+QFTyKpkihDHu6KuCxqYcFRpvtJVU9N2mY7UaZ
# mIVHCh5i2/2c5cFDQo69z2/2jJH9guSf7K3jlVUF80kvbTT3/2fumUC705qAQkDa
# I4lgH4NxkrXp5soK+d3HbLJYQZxmjZsqbx9vVwRDXINdO2mc3jn6hE0183sbbYvx
# bwPBKVLilL97VIvfQHoLcAJ3Py+IBwIAddKvxtYiMhmjO+gwggWDMIIDa6ADAgEC
# Ag5F5rsDgzPDhWVI5v9FUTANBgkqhkiG9w0BAQwFADBMMSAwHgYDVQQLExdHbG9i
# YWxTaWduIFJvb3QgQ0EgLSBSNjETMBEGA1UEChMKR2xvYmFsU2lnbjETMBEGA1UE
# AxMKR2xvYmFsU2lnbjAeFw0xNDEyMTAwMDAwMDBaFw0zNDEyMTAwMDAwMDBaMEwx
# IDAeBgNVBAsTF0dsb2JhbFNpZ24gUm9vdCBDQSAtIFI2MRMwEQYDVQQKEwpHbG9i
# YWxTaWduMRMwEQYDVQQDEwpHbG9iYWxTaWduMIICIjANBgkqhkiG9w0BAQEFAAOC
# Ag8AMIICCgKCAgEAlQfoc8pm+ewUyns89w0I8bRFCyyCtEjG61s8roO4QZIzFKRv
# f+kqzMawiGvFtonRxrL/FM5RFCHsSt0bWsbWh+5NOhUG7WRmC5KAykTec5RO86eJ
# f094YwjIElBtQmYvTbl5KE1SGooagLcZgQ5+xIq8ZEwhHENo1z08isWyZtWQmrcx
# BsW+4m0yBqYe+bnrqqO4v76CY1DQ8BiJ3+QPefXqoh8q0nAue+e8k7ttU+JIfIwQ
# Bzj/ZrJ3YX7g6ow8qrSk9vOVShIHbf2MsonP0KBhd8hYdLDUIzr3XTrKotudCd5d
# RC2Q8YHNV5L6frxQBGM032uTGL5rNrI55KwkNrfw77YcE1eTtt6y+OKFt3OiuDWq
# RfLgnTahb1SK8XJWbi6IxVFCRBWU7qPFOJabTk5aC0fzBjZJdzC8cTflpuwhCHX8
# 5mEWP3fV2ZGXhAps1AJNdMAU7f05+4PyXhShBLAL6f7uj+FuC7IIs2FmCWqxBjpl
# llnA8DX9ydoojRoRh3CBCqiadR2eOoYFAJ7bgNYl+dwFnidZTHY5W+r5paHYgw/R
# /98wEfmFzzNI9cptZBQselhP00sIScWVZBpjDnk99bOMylitnEJFeW4OhxlcVLFl
# tr+Mm9wT6Q1vuC7cZ27JixG1hBSKABlwg3mRl5HUGie/Nx4yB9gUYzwoTK8CAwEA
# AaNjMGEwDgYDVR0PAQH/BAQDAgEGMA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0OBBYE
# FK5sBaOTE+Ki5+LXHNbH8H/IZ1OgMB8GA1UdIwQYMBaAFK5sBaOTE+Ki5+LXHNbH
# 8H/IZ1OgMA0GCSqGSIb3DQEBDAUAA4ICAQCDJe3o0f2VUs2ewASgkWnmXNCE3tyt
# ok/oR3jWZZipW6g8h3wCitFutxZz5l/AVJjVdL7BzeIRka0jGD3d4XJElrSVXsB7
# jpl4FkMTVlezorM7tXfcQHKso+ubNT6xCCGh58RDN3kyvrXnnCxMvEMpmY4w06wh
# 4OMd+tgHM3ZUACIquU0gLnBo2uVT/INc053y/0QMRGby0uO9RgAabQK6JV2NoTFR
# 3VRGHE3bmZbvGhwEXKYV73jgef5d2z6qTFX9mhWpb+Gm+99wMOnD7kJG7cKTBYn6
# fWN7P9BxgXwA6JiuDng0wyX7rwqfIGvdOxOPEoziQRpIenOgd2nHtlx/gsge/lgb
# KCuobK1ebcAF0nu364D+JTf+AptorEJdw+71zNzwUHXSNmmc5nsE324GabbeCglI
# WYfrexRgemSqaUPvkcdM7BjdbO9TLYyZ4V7ycj7PVMi9Z+ykD0xF/9O5MCMHTI8Q
# v4aW2ZlatJlXHKTMuxWJU7osBQ/kxJ4ZsRg01Uyduu33H68klQR4qAO77oHl2l98
# i0qhkHQlp7M+S8gsVr3HyO844lyS8Hn3nIS6dC1hASB+ftHyTwdZX4stQ1LrRgyU
# 4fVmR3l31VRbH60kN8tFWk6gREjI2LCZxRWECfbWSUnAZbjmGnFuoKjxguhFPmzW
# AtcKZ4MFWsmkEDGCA2EwggNdAgEBMHMwXjELMAkGA1UEBhMCQkUxGTAXBgNVBAoT
# EEdsb2JhbFNpZ24gbnYtc2ExNDAyBgNVBAMTK0dsb2JhbFNpZ24gT2ZmbGluZSBS
# NDUgVGltZXN0YW1waW5nIENBIDIwMjUCEQCG3WZYVapKdTc/RsEbxjZ6MAsGCWCG
# SAFlAwQCAqCCAUEwGgYJKoZIhvcNAQkDMQ0GCyqGSIb3DQEJEAEEMCsGCSqGSIb3
# DQEJNDEeMBwwCwYJYIZIAWUDBAICoQ0GCSqGSIb3DQEBDAUAMD8GCSqGSIb3DQEJ
# BDEyBDAhYc9GVoR6uGwQxuS0lVeMziqQcW2NCI87JSI1HeKggxmOm5MprkrQ3TEk
# hQni/wwwgbQGCyqGSIb3DQEJEAIvMYGkMIGhMIGeMIGbBCCghDHv7c8v8oswvL+j
# UVXYRDXjMG40Mj0WjWCq88NCFDB3MGKkYDBeMQswCQYDVQQGEwJCRTEZMBcGA1UE
# ChMQR2xvYmFsU2lnbiBudi1zYTE0MDIGA1UEAxMrR2xvYmFsU2lnbiBPZmZsaW5l
# IFI0NSBUaW1lc3RhbXBpbmcgQ0EgMjAyNQIRAIbdZlhVqkp1Nz9GwRvGNnowDQYJ
# KoZIhvcNAQEMBQAEggGAawJXuFdBtLSrGnvyd1w+BqVFZis3zxav1+NxBuuXhwlP
# aDOtaekj+R7Zh70f0dpMDQrja1jL7uAK3em4y1AmMpTtAcwKn+1IXN6n2kHy3GUl
# gdC2hZ/R232OOk2663hq+K2fYnJK3rdSZz531wzaWKV+FJFVQtgyKNGhJEP40dAa
# GDQoGLjt4ahd7UQmnUCc/0Rv18BU/7neRhZkxTDvwv5CeR3bxucIpRvbRbXEv0Tw
# 9GtTV+sjbN57RdvO0jtiEkUv7FUGhkI1+frYosPNQOSojuYrtgltzv8fXfPLC/Cr
# jQwVNJb0LXTjVSAG8lsvCvYTa+gzXtTmbWxV27GCtUkiiswzwakQJQBk6wLeEie/
# QpZLVpH60EJ2rSgX5jand2Puo/UiOhDisqjo4XDQenlArG3OXKaY6bq9ksxDsWUL
# HrBAQPyaOeoE8ihwrT6Oed34lOlEd5kwCWyL+TLq9du+gTraP8Ciby3zopxCBwjO
# pS+T/n0u/bv9VIRNPlkq
# SIG # End signature block
